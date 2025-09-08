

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


