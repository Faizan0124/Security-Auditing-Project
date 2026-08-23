# Ops Ledger Security Platform

Welcome to the Ops Ledger Security Platform! This repository contains a dual-tier DevSecOps auditing system designed to protect our infrastructure from both external and internal threats.

## 🚀 Quick Start for New Developers

To get up and running on a brand new laptop, follow these steps:

### 1. Prerequisites
Ensure you have the following installed on your machine:
- **Node.js** (v20+ recommended)
- **Git**

### 2. Clone the Repository
```bash
git clone <your-repo-url>
cd "Scanning tool"
```

### 3. Setup Tier 1: Web Dashboard (Black-Box DAST)
The Web Scanner is a Next.js application that performs live passive scanning (SSL, Headers, Exposed Secrets, Reflected XSS) against target URLs.

```bash
cd web-scanner-app
npm install
npm run dev
```
*The dashboard will now be running on `http://localhost:3000`.*

### 4. Setup Tier 2: CLI Engine (White-Box SAST/SCA)
The CLI tool scans our local source code for SQL injections, vulnerable dependencies, and secrets leaked in our Git history.

```bash
cd ../security-audit-cli
npm install

# Link the CLI globally so you can run it from anywhere on your machine
npm link
```

### 5. Install the Pre-Commit Shield
Before you write any code, install the security git hook. This ensures you never accidentally push vulnerable code or hardcoded API keys to GitHub:

```bash
# Inside the root of any project you want to protect:
securityaudit-cli init-hook
```

---

## 🛠️ CLI Usage Guide

Now that the CLI is installed globally, you can run `securityaudit-cli` in any repository on your machine!

**Run a standard security scan:**
```bash
securityaudit-cli scan .
```

**Launch the Interactive TUI Dashboard:**
```bash
securityaudit-cli scan . --tui
```

**Interactively Auto-Fix Vulnerabilities:**
```bash
securityaudit-cli scan . --fix
```

**Scan Git History for Deleted Secrets:**
```bash
securityaudit-cli scan . --history
```

**Export Results for CI/CD pipelines:**
```bash
securityaudit-cli scan . --output results.sarif
```
