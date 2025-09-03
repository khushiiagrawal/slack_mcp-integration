#!/usr/bin/env python3
"""
Semgrep-Slack Integration Agent

This agent fetches Semgrep security findings and sends notifications to Slack
with suggested fixes for identified vulnerabilities.
"""

import asyncio
import json
import logging
import os
import re
import sys
from dataclasses import dataclass, asdict
from typing import List, Dict, Optional, Any
from datetime import datetime
import argparse

import httpx
from slack_sdk import WebClient
from slack_sdk.errors import SlackApiError


# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


@dataclass
class SemgrepFinding:
    """Represents a Semgrep security finding"""
    rule_id: str
    title: str
    description: str
    severity: str
    file_path: str
    line_number: int
    confidence: str
    category: str
    owasp_category: Optional[str] = None
    cwe: Optional[str] = None
    fix_suggestion: Optional[str] = None
    code_snippet: Optional[str] = None


@dataclass
class SlackMessage:
    """Represents a Slack message to be sent"""
    channel: str
    text: str
    blocks: Optional[List[Dict]] = None
    attachments: Optional[List[Dict]] = None


class FixSuggestionEngine:
    """Engine for generating fix suggestions based on finding types"""
    
    def __init__(self):
        self.fix_templates = {
            # SQL Injection
            "sql-injection": {
                "description": "Use parameterized queries to prevent SQL injection",
                "fixes": [
                    "Replace string concatenation with parameterized queries",
                    "Use ORM query builders with proper escaping",
                    "Validate and sanitize all user inputs",
                    "Use prepared statements with placeholders"
                ]
            },
            
            # XSS
            "xss": {
                "description": "Prevent Cross-Site Scripting attacks",
                "fixes": [
                    "Escape user input before rendering in HTML",
                    "Use Content Security Policy (CSP) headers",
                    "Validate and sanitize user inputs",
                    "Use template engines with auto-escaping"
                ]
            },
            
            # Path Traversal
            "path-traversal": {
                "description": "Prevent path traversal attacks",
                "fixes": [
                    "Validate file paths against a whitelist",
                    "Use path.join() or equivalent safe path functions",
                    "Implement proper access controls",
                    "Sanitize user-provided file paths"
                ]
            },
            
            # Command Injection
            "command-injection": {
                "description": "Prevent command injection attacks",
                "fixes": [
                    "Use parameterized command execution",
                    "Validate and sanitize command arguments",
                    "Use subprocess with shell=False",
                    "Implement input validation and whitelisting"
                ]
            },
            
            # Hardcoded Secrets
            "hardcoded-secret": {
                "description": "Remove hardcoded secrets from code",
                "fixes": [
                    "Move secrets to environment variables",
                    "Use a secrets management service",
                    "Implement proper key rotation",
                    "Use configuration files outside version control"
                ]
            },
            
            # Insecure Randomness
            "insecure-random": {
                "description": "Use cryptographically secure random generators",
                "fixes": [
                    "Replace with crypto.randomBytes() or equivalent",
                    "Use cryptographically secure random number generators",
                    "Avoid predictable random seeds",
                    "Use proper entropy sources"
                ]
            }
        }
    
    def get_fix_suggestion(self, finding: SemgrepFinding) -> str:
        """Generate a fix suggestion based on the finding"""
        rule_id_lower = finding.rule_id.lower()
        
        # Try to match against known patterns
        for pattern, fix_info in self.fix_templates.items():
            if pattern in rule_id_lower or pattern in finding.description.lower():
                fixes = "\n".join([f"• {fix}" for fix in fix_info["fixes"]])
                return f"**{fix_info['description']}**\n\n{fixes}"
        
        # Generic fix suggestion based on severity
        if finding.severity.upper() in ["CRITICAL", "HIGH"]:
            return (
                "**High Priority Security Issue**\n\n"
                "• Review the flagged code immediately\n"
                "• Implement proper input validation\n"
                "• Follow security best practices for this vulnerability type\n"
                "• Test the fix thoroughly before deployment"
            )
        
        return (
            "**Security Improvement Needed**\n\n"
            "• Review the flagged code for potential security issues\n"
            "• Implement recommended security practices\n"
            "• Consider using security-focused libraries\n"
            "• Add appropriate validation and sanitization"
        )


class SemgrepIntegration:
    """Integration with Semgrep MCP server"""
    
    def __init__(self, mcp_endpoint: str = "http://localhost:3000"):
        self.mcp_endpoint = mcp_endpoint
        self.client = httpx.AsyncClient()
    
    async def get_findings(self, 
                          repos: Optional[List[str]] = None,
                          severities: Optional[List[str]] = None,
                          status: str = "open",
                          page_size: int = 100) -> List[SemgrepFinding]:
        """Fetch findings from Semgrep MCP server"""
        try:
            # In a real implementation, this would call the MCP server
            # For now, we'll simulate the response structure
            
            # Mock findings for demonstration
            mock_findings = [
                {
                    "rule_id": "javascript.express.security.audit.xss.mustache-escape-disabled",
                    "message": "Mustache auto-escaping is disabled, which may lead to XSS",
                    "severity": "HIGH",
                    "path": "src/app.js",
                    "start": {"line": 42, "col": 5},
                    "metadata": {
                        "category": "security",
                        "technology": ["express"],
                        "owasp": "A03:2021 - Injection",
                        "cwe": "CWE-79"
                    }
                },
                {
                    "rule_id": "python.django.security.injection.sql.django-sql-injection",
                    "message": "Potential SQL injection vulnerability detected",
                    "severity": "CRITICAL",
                    "path": "models/user.py",
                    "start": {"line": 156, "col": 12},
                    "metadata": {
                        "category": "security",
                        "technology": ["django"],
                        "owasp": "A03:2021 - Injection",
                        "cwe": "CWE-89"
                    }
                }
            ]
            
            findings = []
            for finding_data in mock_findings:
                finding = SemgrepFinding(
                    rule_id=finding_data["rule_id"],
                    title=finding_data["message"],
                    description=finding_data["message"],
                    severity=finding_data["severity"],
                    file_path=finding_data["path"],
                    line_number=finding_data["start"]["line"],
                    confidence="HIGH",  # Default confidence
                    category=finding_data["metadata"].get("category", "security"),
                    owasp_category=finding_data["metadata"].get("owasp"),
                    cwe=finding_data["metadata"].get("cwe")
                )
                findings.append(finding)
            
            return findings
            
        except Exception as e:
            logger.error(f"Error fetching Semgrep findings: {e}")
            return []
    
    async def scan_code_files(self, code_files: List[Dict[str, str]]) -> List[SemgrepFinding]:
        """Run a new Semgrep scan on provided code files"""
        try:
            # This would integrate with the semgrep_scan MCP tool
            # For now, return empty list
            logger.info(f"Scanning {len(code_files)} code files")
            return []
            
        except Exception as e:
            logger.error(f"Error scanning code files: {e}")
            return []


class SlackNotifier:
    """Slack notification client"""
    
    def __init__(self, token: str):
        self.client = WebClient(token=token)
        self.fix_engine = FixSuggestionEngine()
    
    def create_finding_blocks(self, finding: SemgrepFinding) -> List[Dict]:
        """Create Slack blocks for a security finding"""
        severity_emoji = {
            "CRITICAL": "🔴",
            "HIGH": "🟠", 
            "MEDIUM": "🟡",
            "LOW": "🟢",
            "INFO": "ℹ️"
        }
        
        emoji = severity_emoji.get(finding.severity, "⚠️")
        fix_suggestion = self.fix_engine.get_fix_suggestion(finding)
        
        blocks = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"{emoji} Security Finding: {finding.severity}"
                }
            },
            {
                "type": "section",
                "fields": [
                    {
                        "type": "mrkdwn",
                        "text": f"*Rule:*\n{finding.rule_id}"
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*File:*\n{finding.file_path}:{finding.line_number}"
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*Severity:*\n{finding.severity}"
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*Category:*\n{finding.category}"
                    }
                ]
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Description:*\n{finding.description}"
                }
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Suggested Fix:*\n{fix_suggestion}"
                }
            }
        ]
        
        # Add OWASP and CWE info if available
        if finding.owasp_category or finding.cwe:
            additional_info = []
            if finding.owasp_category:
                additional_info.append(f"*OWASP:* {finding.owasp_category}")
            if finding.cwe:
                additional_info.append(f"*CWE:* {finding.cwe}")
            
            blocks.append({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": "\n".join(additional_info)
                }
            })
        
        blocks.append({"type": "divider"})
        
        return blocks
    
    def create_summary_blocks(self, findings: List[SemgrepFinding]) -> List[Dict]:
        """Create summary blocks for multiple findings"""
        if not findings:
            return [{
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": "✅ No security issues found!"
                }
            }]
        
        # Count findings by severity
        severity_counts = {}
        for finding in findings:
            severity_counts[finding.severity] = severity_counts.get(finding.severity, 0) + 1
        
        summary_text = f"🔍 **Security Scan Results** - Found {len(findings)} issue(s)\n\n"
        for severity, count in sorted(severity_counts.items()):
            emoji = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}.get(severity, "⚠️")
            summary_text += f"{emoji} {severity}: {count}\n"
        
        return [{
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": summary_text
            }
        }]
    
    async def send_findings_notification(self, 
                                       channel: str, 
                                       findings: List[SemgrepFinding],
                                       include_summary: bool = True) -> bool:
        """Send findings to Slack channel"""
        try:
            if include_summary:
                # Send summary first
                summary_blocks = self.create_summary_blocks(findings)
                await self.send_message(SlackMessage(
                    channel=channel,
                    text=f"Semgrep Security Scan Results - {len(findings)} findings",
                    blocks=summary_blocks
                ))
            
            # Send individual findings (limit to avoid message limits)
            max_findings = 5  # Slack has message limits
            for i, finding in enumerate(findings[:max_findings]):
                blocks = self.create_finding_blocks(finding)
                await self.send_message(SlackMessage(
                    channel=channel,
                    text=f"Security Finding: {finding.rule_id}",
                    blocks=blocks
                ))
            
            # If there are more findings, send a note
            if len(findings) > max_findings:
                await self.send_message(SlackMessage(
                    channel=channel,
                    text=f"... and {len(findings) - max_findings} more findings. Check your Semgrep dashboard for complete results."
                ))
            
            return True
            
        except SlackApiError as e:
            logger.error(f"Slack API error: {e.response['error']}")
            return False
        except Exception as e:
            logger.error(f"Error sending Slack notification: {e}")
            return False
    
    async def send_message(self, message: SlackMessage) -> bool:
        """Send a message to Slack"""
        try:
            response = self.client.chat_postMessage(
                channel=message.channel,
                text=message.text,
                blocks=message.blocks,
                attachments=message.attachments
            )
            logger.info(f"Message sent to {message.channel}: {response['ts']}")
            return True
            
        except SlackApiError as e:
            logger.error(f"Slack API error: {e.response['error']}")
            return False


class SemgrepSlackAgent:
    """Main agent orchestrating Semgrep and Slack integration"""
    
    def __init__(self, slack_token: str, semgrep_mcp_endpoint: str = "http://localhost:3000"):
        self.semgrep = SemgrepIntegration(semgrep_mcp_endpoint)
        self.slack = SlackNotifier(slack_token)
    
    async def run_findings_notification(self, 
                                      slack_channel: str,
                                      repos: Optional[List[str]] = None,
                                      severities: Optional[List[str]] = None,
                                      max_findings: int = 10) -> bool:
        """Run the main workflow: fetch findings and notify Slack"""
        logger.info("Starting Semgrep-Slack integration workflow")
        
        try:
            # Fetch findings from Semgrep
            logger.info("Fetching Semgrep findings...")
            findings = await self.semgrep.get_findings(
                repos=repos,
                severities=severities,
                page_size=max_findings
            )
            
            logger.info(f"Found {len(findings)} security findings")
            
            # Send notifications to Slack
            if findings or True:  # Always send notification, even if no findings
                logger.info(f"Sending notifications to Slack channel: {slack_channel}")
                success = await self.slack.send_findings_notification(
                    channel=slack_channel,
                    findings=findings
                )
                
                if success:
                    logger.info("Successfully sent notifications to Slack")
                    return True
                else:
                    logger.error("Failed to send notifications to Slack")
                    return False
            else:
                logger.info("No findings to report")
                return True
                
        except Exception as e:
            logger.error(f"Error in agent workflow: {e}")
            return False
    
    async def run_code_scan_notification(self, 
                                       slack_channel: str,
                                       code_files: List[Dict[str, str]]) -> bool:
        """Run a new code scan and notify about results"""
        logger.info(f"Starting code scan on {len(code_files)} files")
        
        try:
            # Run Semgrep scan
            findings = await self.semgrep.scan_code_files(code_files)
            
            logger.info(f"Scan completed with {len(findings)} findings")
            
            # Send notifications
            success = await self.slack.send_findings_notification(
                channel=slack_channel,
                findings=findings
            )
            
            return success
            
        except Exception as e:
            logger.error(f"Error in code scan workflow: {e}")
            return False


async def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(description="Semgrep-Slack Integration Agent")
    parser.add_argument("--slack-token", required=True, help="Slack Bot Token")
    parser.add_argument("--slack-channel", required=True, help="Slack channel to post to")
    parser.add_argument("--repos", nargs="*", help="Repository names to scan")
    parser.add_argument("--severities", nargs="*", 
                       choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
                       help="Severity levels to include")
    parser.add_argument("--max-findings", type=int, default=10, 
                       help="Maximum number of findings to process")
    parser.add_argument("--semgrep-endpoint", default="http://localhost:3000",
                       help="Semgrep MCP server endpoint")
    
    args = parser.parse_args()
    
    # Initialize agent
    agent = SemgrepSlackAgent(
        slack_token=args.slack_token,
        semgrep_mcp_endpoint=args.semgrep_endpoint
    )
    
    # Run the workflow
    success = await agent.run_findings_notification(
        slack_channel=args.slack_channel,
        repos=args.repos,
        severities=args.severities,
        max_findings=args.max_findings
    )
    
    if success:
        logger.info("Agent completed successfully")
        sys.exit(0)
    else:
        logger.error("Agent failed")
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())
