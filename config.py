#!/usr/bin/env python3
"""
Configuration management for Semgrep-Slack Integration Agent
"""

import os
from dataclasses import dataclass
from typing import Optional, List
from pathlib import Path


@dataclass
class SlackConfig:
    """Slack configuration"""
    bot_token: str
    app_token: Optional[str] = None
    default_channel: str = "#security-alerts"
    max_findings_per_message: int = 5
    include_summary: bool = True


@dataclass
class SemgrepConfig:
    """Semgrep configuration"""
    mcp_endpoint: str = "http://localhost:3000"
    default_config: str = "auto"
    max_findings: int = 100
    default_severities: List[str] = None
    
    def __post_init__(self):
        if self.default_severities is None:
            self.default_severities = ["CRITICAL", "HIGH", "MEDIUM"]


@dataclass
class AgentConfig:
    """Main agent configuration"""
    slack: SlackConfig
    semgrep: SemgrepConfig
    log_level: str = "INFO"
    enable_platform_integration: bool = True
    enable_local_scanning: bool = True
    
    @classmethod
    def from_env(cls) -> 'AgentConfig':
        """Create configuration from environment variables"""
        
        # Slack configuration
        slack_token = os.getenv("SLACK_BOT_TOKEN")
        if not slack_token:
            raise ValueError("SLACK_BOT_TOKEN environment variable is required")
        
        slack_config = SlackConfig(
            bot_token=slack_token,
            app_token=os.getenv("SLACK_APP_TOKEN"),
            default_channel=os.getenv("SLACK_DEFAULT_CHANNEL", "#security-alerts"),
            max_findings_per_message=int(os.getenv("SLACK_MAX_FINDINGS", "5")),
            include_summary=os.getenv("SLACK_INCLUDE_SUMMARY", "true").lower() == "true"
        )
        
        # Semgrep configuration
        severities_str = os.getenv("SEMGREP_DEFAULT_SEVERITIES", "CRITICAL,HIGH,MEDIUM")
        severities = [s.strip().upper() for s in severities_str.split(",") if s.strip()]
        
        semgrep_config = SemgrepConfig(
            mcp_endpoint=os.getenv("SEMGREP_MCP_ENDPOINT", "http://localhost:3000"),
            default_config=os.getenv("SEMGREP_DEFAULT_CONFIG", "auto"),
            max_findings=int(os.getenv("SEMGREP_MAX_FINDINGS", "100")),
            default_severities=severities
        )
        
        return cls(
            slack=slack_config,
            semgrep=semgrep_config,
            log_level=os.getenv("LOG_LEVEL", "INFO"),
            enable_platform_integration=os.getenv("ENABLE_PLATFORM", "true").lower() == "true",
            enable_local_scanning=os.getenv("ENABLE_LOCAL_SCAN", "true").lower() == "true"
        )
    
    @classmethod
    def from_file(cls, config_path: str) -> 'AgentConfig':
        """Load configuration from file (JSON or YAML)"""
        import json
        
        config_file = Path(config_path)
        if not config_file.exists():
            raise FileNotFoundError(f"Configuration file not found: {config_path}")
        
        with open(config_file, 'r') as f:
            if config_path.endswith('.json'):
                data = json.load(f)
            elif config_path.endswith(('.yml', '.yaml')):
                import yaml
                data = yaml.safe_load(f)
            else:
                raise ValueError("Configuration file must be JSON or YAML")
        
        # Create configurations from loaded data
        slack_config = SlackConfig(**data.get('slack', {}))
        semgrep_config = SemgrepConfig(**data.get('semgrep', {}))
        
        return cls(
            slack=slack_config,
            semgrep=semgrep_config,
            log_level=data.get('log_level', 'INFO'),
            enable_platform_integration=data.get('enable_platform_integration', True),
            enable_local_scanning=data.get('enable_local_scanning', True)
        )


def load_config() -> AgentConfig:
    """Load configuration with fallback logic"""
    
    # Try to load from config file first
    config_file = os.getenv("CONFIG_FILE")
    if config_file and os.path.exists(config_file):
        try:
            return AgentConfig.from_file(config_file)
        except Exception as e:
            print(f"Warning: Failed to load config file {config_file}: {e}")
    
    # Fallback to environment variables
    return AgentConfig.from_env()


# Example configuration templates
EXAMPLE_CONFIG_JSON = '''
{
  "slack": {
    "bot_token": "xoxb-your-bot-token",
    "default_channel": "#security-alerts",
    "max_findings_per_message": 5,
    "include_summary": true
  },
  "semgrep": {
    "mcp_endpoint": "http://localhost:3000",
    "default_config": "auto",
    "max_findings": 100,
    "default_severities": ["CRITICAL", "HIGH", "MEDIUM"]
  },
  "log_level": "INFO",
  "enable_platform_integration": true,
  "enable_local_scanning": true
}
'''

EXAMPLE_CONFIG_YAML = '''
slack:
  bot_token: "xoxb-your-bot-token"
  default_channel: "#security-alerts"
  max_findings_per_message: 5
  include_summary: true

semgrep:
  mcp_endpoint: "http://localhost:3000"
  default_config: "auto"
  max_findings: 100
  default_severities:
    - "CRITICAL"
    - "HIGH" 
    - "MEDIUM"

log_level: "INFO"
enable_platform_integration: true
enable_local_scanning: true
'''

EXAMPLE_ENV_FILE = '''
# Slack Configuration
SLACK_BOT_TOKEN=xoxb-your-bot-token
SLACK_APP_TOKEN=xapp-your-app-token
SLACK_DEFAULT_CHANNEL=#security-alerts
SLACK_MAX_FINDINGS=5
SLACK_INCLUDE_SUMMARY=true

# Semgrep Configuration  
SEMGREP_MCP_ENDPOINT=http://localhost:3000
SEMGREP_DEFAULT_CONFIG=auto
SEMGREP_MAX_FINDINGS=100
SEMGREP_DEFAULT_SEVERITIES=CRITICAL,HIGH,MEDIUM

# Agent Configuration
LOG_LEVEL=INFO
ENABLE_PLATFORM=true
ENABLE_LOCAL_SCAN=true
'''
