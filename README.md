

## Features

- 🔍 **Multiple Scanning Options**: Platform findings, local file scanning, directory scanning
- 🚨 **Smart Slack Notifications**: Rich, formatted messages with severity indicators
- 🛠️ **Fix Suggestions**: Intelligent suggestions based on vulnerability types
- ⚙️ **Flexible Configuration**: Environment variables, config files, or CLI arguments
- 🔧 **MCP Integration**: Direct integration with Semgrep MCP server tools
- 📊 **Comprehensive Reporting**: Summary and detailed findings
- 🎯 **Filtering**: By severity, repository, file types, etc.

## Architecture

```
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│                 │    │                  │    │                 │
│   Semgrep MCP   │◄───┤  Integration     │───►│  Slack Client   │
│     Server      │    │     Agent        │    │                 │
│                 │    │                  │    │                 │
└─────────────────┘    └──────────────────┘    └─────────────────┘
         │                       │                       │
         │                       │                       │
         ▼                       ▼                       ▼
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│                 │    │                  │    │                 │
│ Security Scans  │    │ Fix Suggestion   │    │ Slack Channel   │
│   & Findings    │    │     Engine       │    │ Notifications   │
│                 │    │                  │    │                 │
└─────────────────┘    └──────────────────┘    └─────────────────┘
```

## Installation

### Prerequisites

- Python 3.8+
- Slack Bot Token with appropriate permissions
- Semgrep MCP server (optional for platform integration)

### Setup

1. **Clone/Download the files**:
   ```bash
   # Download all the Python files to a directory
   mkdir semgrep-slack-agent
   cd semgrep-slack-agent
   # Copy all .py files here
   ```

2. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

3. **Set up Slack Bot**:
   - Go to [Slack API](https://api.slack.com/apps)
   - Create a new app
   - Add Bot Token Scopes: `chat:write`, `channels:read`, `groups:read`
   - Install app to workspace
   - Copy the Bot User OAuth Token

4. **Configure the agent**:
   ```bash
   # Generate configuration template
   python semgrep_slack_cli.py generate-config --output .env --format env
   
   # Edit the .env file with your settings
   nano .env
   ```

## Configuration

### Environment Variables

```bash
# Slack Configuration
SLACK_BOT_TOKEN=xoxb-your-bot-token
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
```

### JSON Configuration

```json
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
```

## Usage

### Command Line Interface

The agent provides a comprehensive CLI with multiple scanning options:

#### 1. Platform Findings Scan
Fetch findings from Semgrep AppSec Platform:

```bash
# Scan all repos with default settings
python semgrep_slack_cli.py platform

# Scan specific repositories
python semgrep_slack_cli.py platform --repos myorg/repo1 myorg/repo2

# Filter by severity levels
python semgrep_slack_cli.py platform --severities CRITICAL HIGH

# Custom channel
python semgrep_slack_cli.py platform --channel #dev-security
```

#### 2. Local File Scanning
Scan specific files:

```bash
# Scan specific files
python semgrep_slack_cli.py scan-files app.py utils.py models.py

# With custom Semgrep config
python semgrep_slack_cli.py scan-files *.py --config-rule p/security-audit

# Custom channel
python semgrep_slack_cli.py scan-files src/*.js --channel #frontend-security
```

#### 3. Security Check
Run fast security check on files:

```bash
# Quick security check
python semgrep_slack_cli.py security-check app.py utils.py

# Check all Python files
python semgrep_slack_cli.py security-check *.py
```

#### 4. Directory Scanning
Scan entire directories:

```bash
# Scan directory with default extensions (.py, .js, .ts, .java, .go)
python semgrep_slack_cli.py scan-directory ./src

# Custom file extensions
python semgrep_slack_cli.py scan-directory ./app --extensions .py .js .ts

# Non-recursive scan
python semgrep_slack_cli.py scan-directory ./lib --recursive=false
```

#### 5. Configuration Management
Generate configuration templates:

```bash
# Generate .env file
python semgrep_slack_cli.py generate-config --output .env --format env

# Generate JSON config
python semgrep_slack_cli.py generate-config --output config.json --format json
```

### Programmatic Usage

#### Basic Agent Usage

```python
import asyncio
from semgrep_slack_agent import SemgrepSlackAgent

async def main():
    agent = SemgrepSlackAgent(
        slack_token="xoxb-your-token"
    )
    
    # Run findings notification
    await agent.run_findings_notification(
        slack_channel="#security-alerts",
        repos=["myorg/repo1"],
        severities=["CRITICAL", "HIGH"]
    )

asyncio.run(main())
```

#### Enhanced MCP Integration

```python
import asyncio
from semgrep_mcp_integration import EnhancedSemgrepSlackAgent

async def main():
    agent = EnhancedSemgrepSlackAgent(
        slack_token="xoxb-your-token"
    )
    
    # Code files to scan
    code_files = [
        {
            "filename": "app.py",
            "content": "import subprocess\nsubprocess.run('ls', shell=True)"
        }
    ]
    
    # Run security check
    await agent.run_security_check_notification(
        slack_channel="#security-alerts",
        code_files=code_files
    )

asyncio.run(main())
```

#### Using Configuration

```python
from config import load_config
from semgrep_mcp_integration import EnhancedSemgrepSlackAgent

# Load configuration
config = load_config()

# Initialize agent
agent = EnhancedSemgrepSlackAgent(
    slack_token=config.slack.bot_token
)

# Use configuration values
await agent.run_platform_findings_notification(
    slack_channel=config.slack.default_channel,
    severities=config.semgrep.default_severities
)
```

## Slack Message Format

The agent sends rich, formatted messages to Slack:

### Summary Message
```
🔍 Security Scan Results - Found 3 issue(s)

🔴 CRITICAL: 1
🟠 HIGH: 1  
🟡 MEDIUM: 1
```

### Individual Finding
```
🔴 Security Finding: CRITICAL

Rule: python.lang.security.audit.dangerous-subprocess-use
File: app/utils.py:45
Severity: CRITICAL
Category: security

Description: Dangerous subprocess call with shell=True

Suggested Fix:
**Prevent command injection attacks**

• Use parameterized command execution
• Validate and sanitize command arguments  
• Use subprocess with shell=False
• Implement input validation and whitelisting

OWASP: A03:2021 - Injection
CWE: CWE-78
```

## Fix Suggestions

The agent provides intelligent fix suggestions based on vulnerability types:

### Supported Vulnerability Types

- **SQL Injection**: Parameterized queries, input validation
- **Cross-Site Scripting (XSS)**: Output encoding, CSP headers
- **Command Injection**: Safe subprocess usage, input sanitization
- **Path Traversal**: Path validation, safe file operations
- **Hardcoded Secrets**: Environment variables, secrets management
- **Insecure Randomness**: Cryptographically secure generators

### Custom Fix Templates

You can extend the fix suggestion engine by modifying the `FixSuggestionEngine` class:

```python
class FixSuggestionEngine:
    def __init__(self):
        self.fix_templates = {
            "custom-vulnerability": {
                "description": "Fix description",
                "fixes": [
                    "Fix step 1",
                    "Fix step 2",
                    "Fix step 3"
                ]
            }
        }
```

## Integration with CI/CD

### GitHub Actions

```yaml
name: Security Scan
on: [push, pull_request]

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      
      - name: Setup Python
        uses: actions/setup-python@v4
        with:
          python-version: '3.9'
      
      - name: Install dependencies
        run: pip install -r requirements.txt
      
      - name: Run security scan
        env:
          SLACK_BOT_TOKEN: ${{ secrets.SLACK_BOT_TOKEN }}
        run: |
          python semgrep_slack_cli.py scan-directory ./src --channel #ci-security
```

### Jenkins Pipeline

```groovy
pipeline {
    agent any
    
    environment {
        SLACK_BOT_TOKEN = credentials('slack-bot-token')
    }
    
    stages {
        stage('Security Scan') {
            steps {
                script {
                    sh 'pip install -r requirements.txt'
                    sh 'python semgrep_slack_cli.py scan-directory ./src'
                }
            }
        }
    }
}
```

## Advanced Configuration

### Filtering and Customization

```bash
# Filter by multiple severities
python semgrep_slack_cli.py platform --severities CRITICAL HIGH

# Custom MCP endpoint
python semgrep_slack_cli.py scan-files *.py --config config.json

# Multiple repositories
python semgrep_slack_cli.py platform --repos org/repo1 org/repo2 org/repo3

# Custom file extensions for directory scan
python semgrep_slack_cli.py scan-directory ./app --extensions .py .js .ts .jsx .tsx
```

### Webhook Integration

For automated scanning, you can set up webhooks to trigger scans:

```python
from flask import Flask, request
import asyncio
from semgrep_mcp_integration import EnhancedSemgrepSlackAgent

app = Flask(__name__)
agent = EnhancedSemgrepSlackAgent(slack_token="your-token")

@app.route('/webhook/scan', methods=['POST'])
def webhook_scan():
    data = request.json
    repo = data.get('repository', {}).get('full_name')
    
    # Trigger async scan
    asyncio.create_task(
        agent.run_platform_findings_notification(
            slack_channel="#security-alerts",
            repos=[repo]
        )
    )
    
    return {"status": "scanning"}
```

## Troubleshooting

### Common Issues

1. **Slack API Errors**:
   - Verify bot token has correct permissions
   - Check channel exists and bot is invited
   - Ensure bot has `chat:write` scope

2. **Configuration Issues**:
   - Use `generate-config` to create template
   - Check environment variable names match exactly
   - Verify JSON syntax if using config file

3. **MCP Connection Issues**:
   - Ensure Semgrep MCP server is running
   - Check endpoint URL is correct
   - Verify network connectivity

4. **File Reading Errors**:
   - Check file permissions
   - Ensure files exist and are readable
   - Verify file encoding (UTF-8 recommended)

### Debug Mode

Enable debug logging for troubleshooting:

```bash
python semgrep_slack_cli.py scan-files app.py --log-level DEBUG
```

### Logging

Logs are written to both console and `semgrep_slack_agent.log`:

```bash
tail -f semgrep_slack_agent.log
```

## Contributing

1. Fork the repository
2. Create feature branch
3. Add tests for new functionality  
4. Ensure all tests pass
5. Submit pull request

## License

MIT License - see LICENSE file for details.

## Support

For issues and questions:
- Check the troubleshooting section
- Review logs for error details
- Open an issue with detailed information
