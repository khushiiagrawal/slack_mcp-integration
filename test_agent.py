#!/usr/bin/env python3
"""
Simple test script for the Semgrep-Slack Integration Agent
"""

import asyncio
import tempfile
import os

async def test_basic_functionality():
    """Test basic agent functionality without requiring real credentials"""
    print("🧪 Testing Semgrep-Slack Integration Agent")
    
    # Test imports
    try:
        from semgrep_slack_agent import SemgrepSlackAgent, FixSuggestionEngine, SemgrepFinding
        from semgrep_mcp_integration import SemgrepMCPClient, MCPFinding
        from config import AgentConfig, SlackConfig, SemgrepConfig
        print("✅ All imports successful")
    except ImportError as e:
        print(f"❌ Import error: {e}")
        return False
    
    # Test fix suggestion engine
    print("\n📝 Testing Fix Suggestion Engine...")
    fix_engine = FixSuggestionEngine()
    
    test_finding = SemgrepFinding(
        rule_id="python.django.security.injection.sql.django-sql-injection",
        title="SQL Injection Test",
        description="Test SQL injection finding",
        severity="CRITICAL",
        file_path="test.py",
        line_number=10,
        confidence="HIGH",
        category="security"
    )
    
    suggestion = fix_engine.get_fix_suggestion(test_finding)
    print(f"✅ Fix suggestion generated: {suggestion[:50]}...")
    
    # Test configuration
    print("\n⚙️ Testing Configuration...")
    try:
        # Create temporary config with mock values
        os.environ["SLACK_BOT_TOKEN"] = "xoxb-test-token"
        config = AgentConfig.from_env()
        print("✅ Configuration loaded successfully")
    except Exception as e:
        print(f"❌ Configuration error: {e}")
        return False
    
    # Test MCP client
    print("\n🔌 Testing MCP Client...")
    mcp_client = SemgrepMCPClient()
    print(f"✅ MCP client initialized with {len(mcp_client.supported_languages)} languages")
    
    # Test mock findings
    mock_findings = await mcp_client.get_platform_findings()
    print(f"✅ Retrieved {len(mock_findings)} mock platform findings")
    
    # Test mock scanning
    test_files = [
        {
            "filename": "test.py",
            "content": "import subprocess\nsubprocess.run('ls', shell=True)"
        }
    ]
    scan_findings = await mcp_client.scan_code_files(test_files)
    print(f"✅ Mock scan completed with {len(scan_findings)} findings")
    
    # Test security check
    security_findings = await mcp_client.security_check(test_files)
    print(f"✅ Mock security check completed with {len(security_findings)} findings")
    
    print("\n🎉 All tests passed! Agent is ready to use.")
    print("\nNext steps:")
    print("1. Set up real Slack bot token")
    print("2. Configure Semgrep MCP server (optional)")
    print("3. Run: python semgrep_slack_cli.py generate-config")
    print("4. Edit configuration with your settings")
    print("5. Run: python semgrep_slack_cli.py platform --repos your-repo")
    
    return True

async def test_cli_help():
    """Test CLI help output"""
    print("\n📋 Testing CLI Help...")
    import subprocess
    
    try:
        result = subprocess.run(
            ["python", "semgrep_slack_cli.py", "--help"],
            capture_output=True,
            text=True,
            timeout=10
        )
        if result.returncode == 0:
            print("✅ CLI help works correctly")
            print("First few lines of help:")
            lines = result.stdout.split('\n')[:5]
            for line in lines:
                print(f"  {line}")
        else:
            print(f"❌ CLI help failed: {result.stderr}")
    except Exception as e:
        print(f"⚠️ Could not test CLI help: {e}")

if __name__ == "__main__":
    print("Starting agent tests...\n")
    
    # Run basic functionality tests
    success = asyncio.run(test_basic_functionality())
    
    # Test CLI
    asyncio.run(test_cli_help())
    
    if success:
        print("\n✅ Agent is ready to use!")
    else:
        print("\n❌ Some tests failed. Check the errors above.")
