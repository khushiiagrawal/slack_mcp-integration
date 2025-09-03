#!/usr/bin/env python3
"""
Semgrep-Slack Integration CLI

A comprehensive command-line tool for integrating Semgrep security findings
with Slack notifications, including fix suggestions.
"""

import asyncio
import logging
import sys
import os
import json
from pathlib import Path
from typing import List, Optional, Dict, Any
import argparse

try:
    from config import load_config, AgentConfig, EXAMPLE_ENV_FILE, EXAMPLE_CONFIG_JSON
    from semgrep_mcp_integration import EnhancedSemgrepSlackAgent, SemgrepMCPClient
    from semgrep_slack_agent import SemgrepSlackAgent
except ImportError as e:
    print(f"Import error: {e}")
    print("Make sure all required modules are in the same directory")
    sys.exit(1)


def setup_logging(level: str = "INFO"):
    """Setup logging configuration"""
    logging.basicConfig(
        level=getattr(logging, level.upper()),
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.StreamHandler(sys.stdout),
            logging.FileHandler('semgrep_slack_agent.log')
        ]
    )


class SemgrepSlackCLI:
    """Main CLI application"""
    
    def __init__(self):
        self.config: Optional[AgentConfig] = None
        self.agent: Optional[EnhancedSemgrepSlackAgent] = None
        self.logger = logging.getLogger(__name__)
    
    def load_configuration(self, config_file: Optional[str] = None) -> bool:
        """Load configuration from file or environment"""
        try:
            if config_file:
                os.environ["CONFIG_FILE"] = config_file
            
            self.config = load_config()
            setup_logging(self.config.log_level)
            
            self.agent = EnhancedSemgrepSlackAgent(
                slack_token=self.config.slack.bot_token
            )
            
            self.logger.info("Configuration loaded successfully")
            return True
            
        except Exception as e:
            print(f"Error loading configuration: {e}")
            return False
    
    async def run_platform_scan(self, 
                               channel: Optional[str] = None,
                               repos: Optional[List[str]] = None,
                               severities: Optional[List[str]] = None) -> bool:
        """Run platform findings scan"""
        if not self.agent:
            self.logger.error("Agent not initialized")
            return False
        
        channel = channel or self.config.slack.default_channel
        severities = severities or self.config.semgrep.default_severities
        
        self.logger.info(f"Running platform scan for repos: {repos}, severities: {severities}")
        
        return await self.agent.run_platform_findings_notification(
            slack_channel=channel,
            repos=repos,
            severities=severities
        )
    
    async def run_code_scan(self, 
                          files: List[str],
                          channel: Optional[str] = None,
                          config: Optional[str] = None) -> bool:
        """Run code file scan"""
        if not self.agent:
            self.logger.error("Agent not initialized")
            return False
        
        channel = channel or self.config.slack.default_channel
        config = config or self.config.semgrep.default_config
        
        # Read code files
        code_files = []
        for file_path in files:
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                    code_files.append({
                        'filename': file_path,
                        'content': content
                    })
            except Exception as e:
                self.logger.error(f"Error reading file {file_path}: {e}")
                continue
        
        if not code_files:
            self.logger.error("No valid code files found")
            return False
        
        self.logger.info(f"Scanning {len(code_files)} code files")
        
        return await self.agent.run_code_scan_notification(
            slack_channel=channel,
            code_files=code_files,
            config=config
        )
    
    async def run_security_check(self, 
                               files: List[str],
                               channel: Optional[str] = None) -> bool:
        """Run security check on files"""
        if not self.agent:
            self.logger.error("Agent not initialized")
            return False
        
        channel = channel or self.config.slack.default_channel
        
        # Read code files
        code_files = []
        for file_path in files:
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                    code_files.append({
                        'filename': file_path,
                        'content': content
                    })
            except Exception as e:
                self.logger.error(f"Error reading file {file_path}: {e}")
                continue
        
        if not code_files:
            self.logger.error("No valid code files found")
            return False
        
        self.logger.info(f"Running security check on {len(code_files)} files")
        
        return await self.agent.run_security_check_notification(
            slack_channel=channel,
            code_files=code_files
        )
    
    async def run_directory_scan(self, 
                               directory: str,
                               channel: Optional[str] = None,
                               extensions: Optional[List[str]] = None,
                               recursive: bool = True) -> bool:
        """Scan all files in a directory"""
        if not os.path.isdir(directory):
            self.logger.error(f"Directory not found: {directory}")
            return False
        
        extensions = extensions or ['.py', '.js', '.ts', '.java', '.go', '.php', '.rb']
        
        # Find files to scan
        files_to_scan = []
        dir_path = Path(directory)
        
        if recursive:
            for ext in extensions:
                files_to_scan.extend(dir_path.rglob(f"*{ext}"))
        else:
            for ext in extensions:
                files_to_scan.extend(dir_path.glob(f"*{ext}"))
        
        if not files_to_scan:
            self.logger.warning(f"No files found in {directory} with extensions {extensions}")
            return True
        
        file_paths = [str(f) for f in files_to_scan]
        self.logger.info(f"Found {len(file_paths)} files to scan")
        
        return await self.run_code_scan(file_paths, channel)
    
    def generate_config_template(self, output_file: str, format_type: str = "env"):
        """Generate configuration template"""
        try:
            if format_type == "env":
                content = EXAMPLE_ENV_FILE
            elif format_type == "json":
                content = EXAMPLE_CONFIG_JSON
            else:
                raise ValueError("Format must be 'env' or 'json'")
            
            with open(output_file, 'w') as f:
                f.write(content)
            
            print(f"Configuration template written to {output_file}")
            
        except Exception as e:
            print(f"Error generating config template: {e}")


def create_parser() -> argparse.ArgumentParser:
    """Create argument parser"""
    parser = argparse.ArgumentParser(
        description="Semgrep-Slack Integration Agent",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Run platform scan for specific repos
  python semgrep_slack_cli.py platform --repos myorg/repo1 myorg/repo2 --severities CRITICAL HIGH

  # Scan local files  
  python semgrep_slack_cli.py scan-files app.py utils.py --channel #dev-security

  # Security check on directory
  python semgrep_slack_cli.py security-check src/ --recursive

  # Scan entire directory
  python semgrep_slack_cli.py scan-directory ./src --extensions .py .js

  # Generate configuration template
  python semgrep_slack_cli.py generate-config --output .env --format env
        """
    )
    
    parser.add_argument(
        "--config", 
        help="Configuration file path"
    )
    parser.add_argument(
        "--channel", 
        help="Slack channel to post to (overrides config)"
    )
    parser.add_argument(
        "--log-level", 
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        default="INFO",
        help="Logging level"
    )
    
    subparsers = parser.add_subparsers(dest="command", help="Available commands")
    
    # Platform scan command
    platform_parser = subparsers.add_parser("platform", help="Scan Semgrep AppSec Platform")
    platform_parser.add_argument("--repos", nargs="*", help="Repository names")
    platform_parser.add_argument("--severities", nargs="*", 
                                choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
                                help="Severity levels")
    
    # File scan command
    scan_parser = subparsers.add_parser("scan-files", help="Scan specific files")
    scan_parser.add_argument("files", nargs="+", help="Files to scan")
    scan_parser.add_argument("--config-rule", help="Semgrep config to use")
    
    # Security check command
    security_parser = subparsers.add_parser("security-check", help="Run security check")
    security_parser.add_argument("files", nargs="+", help="Files to check")
    
    # Directory scan command
    dir_parser = subparsers.add_parser("scan-directory", help="Scan directory")
    dir_parser.add_argument("directory", help="Directory to scan")
    dir_parser.add_argument("--extensions", nargs="*", 
                          default=[".py", ".js", ".ts", ".java", ".go"],
                          help="File extensions to scan")
    dir_parser.add_argument("--recursive", action="store_true", default=True,
                          help="Scan subdirectories recursively")
    
    # Config generation command
    config_parser = subparsers.add_parser("generate-config", help="Generate config template")
    config_parser.add_argument("--output", default=".env", help="Output file")
    config_parser.add_argument("--format", choices=["env", "json"], default="env",
                             help="Config format")
    
    return parser


async def main():
    """Main entry point"""
    parser = create_parser()
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        return
    
    # Handle config generation separately
    if args.command == "generate-config":
        cli = SemgrepSlackCLI()
        cli.generate_config_template(args.output, args.format)
        return
    
    # Initialize CLI
    cli = SemgrepSlackCLI()
    
    if not cli.load_configuration(args.config):
        print("Failed to load configuration. Use 'generate-config' to create a template.")
        sys.exit(1)
    
    # Execute command
    success = False
    
    try:
        if args.command == "platform":
            success = await cli.run_platform_scan(
                channel=args.channel,
                repos=args.repos,
                severities=args.severities
            )
        
        elif args.command == "scan-files":
            success = await cli.run_code_scan(
                files=args.files,
                channel=args.channel,
                config=getattr(args, 'config_rule', None)
            )
        
        elif args.command == "security-check":
            success = await cli.run_security_check(
                files=args.files,
                channel=args.channel
            )
        
        elif args.command == "scan-directory":
            success = await cli.run_directory_scan(
                directory=args.directory,
                channel=args.channel,
                extensions=args.extensions,
                recursive=args.recursive
            )
        
        else:
            print(f"Unknown command: {args.command}")
            parser.print_help()
            sys.exit(1)
    
    except Exception as e:
        logging.error(f"Command failed: {e}")
        success = False
    
    if success:
        print("✅ Command completed successfully")
        sys.exit(0)
    else:
        print("❌ Command failed")
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())
