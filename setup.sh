#!/bin/bash

# Semgrep-Slack Integration Agent Setup Script

echo "🚀 Setting up Semgrep-Slack Integration Agent"
echo "=============================================="

# Check Python version
echo "📋 Checking Python version..."
if command -v python3 &> /dev/null; then
    PYTHON_VERSION=$(python3 -c 'import sys; print(".".join(map(str, sys.version_info[:2])))')
    echo "✅ Python $PYTHON_VERSION found"
    
    # Check if version is >= 3.8
    if python3 -c 'import sys; exit(0 if sys.version_info >= (3, 8) else 1)'; then
        echo "✅ Python version is compatible"
    else
        echo "❌ Python 3.8+ required. Please upgrade Python."
        exit 1
    fi
else
    echo "❌ Python3 not found. Please install Python 3.8+."
    exit 1
fi

# Create virtual environment
echo ""
echo "🏗️ Creating virtual environment..."
if [ ! -d "venv" ]; then
    python3 -m venv venv
    echo "✅ Virtual environment created"
else
    echo "✅ Virtual environment already exists"
fi

# Activate virtual environment
echo "🔌 Activating virtual environment..."
source venv/bin/activate

# Install dependencies
echo ""
echo "📦 Installing dependencies..."
pip install --upgrade pip
pip install slack-sdk httpx

# Check if requirements.txt exists and install from it
if [ -f "requirements.txt" ]; then
    echo "📋 Installing from requirements.txt..."
    pip install -r requirements.txt
fi

echo "✅ Dependencies installed"

# Run tests
echo ""
echo "🧪 Running tests..."
python3 simple_test.py

if [ $? -eq 0 ]; then
    echo ""
    echo "✅ Tests passed!"
else
    echo ""
    echo "❌ Tests failed. Check the output above."
    exit 1
fi

# Generate configuration template
echo ""
echo "⚙️ Generating configuration template..."
python3 semgrep_slack_cli.py generate-config --output .env --format env

if [ $? -eq 0 ]; then
    echo "✅ Configuration template created as .env"
else
    echo "⚠️ Could not generate config template automatically"
    echo "Creating manual .env file..."
    
    cat > .env << 'EOF'
# Slack Configuration
SLACK_BOT_TOKEN=xoxb-your-bot-token-here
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
EOF
    echo "✅ Manual .env file created"
fi

# Create example vulnerable files for testing
echo ""
echo "📝 Creating example files for testing..."

mkdir -p examples

cat > examples/vulnerable.py << 'EOF'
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
EOF

cat > examples/vulnerable.js << 'EOF'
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
EOF

echo "✅ Example vulnerable files created in examples/ directory"

echo ""
echo "🎉 Setup completed successfully!"
echo ""
echo "📋 Next Steps:"
echo "1. Edit .env file with your Slack bot token:"
echo "   nano .env"
echo ""
echo "2. Set up a Slack bot:"
echo "   - Go to https://api.slack.com/apps"
echo "   - Create a new app"
echo "   - Add Bot Token Scopes: chat:write, channels:read"
echo "   - Install app to workspace"
echo "   - Copy the Bot User OAuth Token to .env"
echo ""
echo "3. Test the agent:"
echo "   python3 semgrep_slack_cli.py security-check examples/vulnerable.py"
echo ""
echo "4. Run a directory scan:"
echo "   python3 semgrep_slack_cli.py scan-directory examples/"
echo ""
echo "5. Run platform findings (if you have Semgrep AppSec Platform):"
echo "   python3 semgrep_slack_cli.py platform --repos your-org/your-repo"
echo ""
echo "📚 For more help, see README.md or run:"
echo "   python3 semgrep_slack_cli.py --help"
echo ""
echo "🔧 Virtual environment activated. To activate later, run:"
echo "   source venv/bin/activate"
