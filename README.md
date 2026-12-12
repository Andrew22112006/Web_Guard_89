
# 🛡️ WebGuard
### Intelligent Website Reliability and Security Assessment System Using Python

## 📌 Project Overview

WebGuard is a Python-based website reliability and security assessment system designed to identify potential security risks associated with website URLs.

The application analyzes websites using multiple assessment modules, evaluates potential risks, generates a risk score, stores scan history and produces downloadable PDF security reports.

It provides an interactive dashboard through which users can analyze websites and understand their security status.

## 🎯 Objectives

- Analyze website URLs for suspicious patterns.
- Examine SSL certificates and HTTPS support.
- Retrieve domain registration information.
- Analyze website redirects.
- Check domain reputation against a configured suspicious-domain list.
- Calculate an overall website risk score.
- Maintain a history of previous website scans.
- Generate downloadable PDF security reports.

## ✨ Key Features

### 1. URL Analysis
- Validates and normalizes website URLs.
- Identifies suspicious URL patterns.
- Detects IP-based URLs and suspicious keywords.
- Checks for URL shorteners and embedded credentials.

### 2. SSL Certificate Analysis
- Checks HTTPS support.
- Verifies SSL certificate validity.
- Retrieves certificate issuer and expiry information.
- Calculates remaining certificate validity.

### 3. Domain Information
- Retrieves domain registration information using WHOIS.
- Displays available registration details.

### 4. Redirect Analysis
- Examines website redirection chains.
- Identifies the final destination URL.
- Checks redirect destinations for public IP addresses.

### 5. Domain Reputation Checking
- Checks domains against a locally configured suspicious-domain list.
- Identifies configured suspicious domains and their subdomains.

### 6. Risk Assessment Engine
- Calculates a risk score between 0 and 100.
- Assigns a risk category based on configured rules.
- Displays reasons contributing to the risk score.

### 7. Interactive Dashboard
- Displays website security information.
- Provides KPI cards and a risk gauge chart.
- Shows security recommendations and analysis results.

### 8. Scan History Management
- Stores previous scans using SQLite.
- Displays risk statistics and visualizations.
- Supports filtering by risk level, website and scan date.
- Provides detailed scan information.
- Supports CSV and Excel exports.

### 9. PDF Security Reports
- Generates downloadable PDF reports.
- Includes risk findings and recommendations.
- Provides technical analysis results.

## 🧰 Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| Streamlit | Interactive web application |
| Pandas | Data handling and analysis |
| Plotly | Data visualization |
| SQLite | Scan history database |
| Python-WHOIS | Domain registration lookup |
| Requests | HTTP operations |
| ReportLab | PDF report generation |
| OpenPyXL | Excel export |

## 📁 Project Structure

```text
APP PROJECT/
│
├── app.py
│
├── modules/
│   ├── url_analyzer.py
│   ├── ssl_analyzer.py
│   ├── domain_analyzer.py
│   ├── redirect_analyzer.py
│   ├── reputation_checker.py
│   ├── risk_engine.py
│   └── report_generator.py
│
├── database/
│   ├── db.py
│   └── webguard.db
│
├── assets/
│   └── style.css
│
├── reports/
│
├── requirements.txt
└── README.md
```

## ⚙️ Installation and Setup

### Step 1: Clone the Repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
```

### Step 2: Navigate to the Project Folder

```bash
cd APP-PROJECT
```

### Step 3: Create a Virtual Environment

```bash
python -m venv venv
```

### Step 4: Activate the Virtual Environment

For Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

### Step 5: Install Dependencies

```bash
python -m pip install -r requirements.txt
```

### Step 6: Run the Application

```bash
streamlit run app.py
```

The WebGuard application will open in your default browser.

## 📊 Risk Classification

| Risk Score | Risk Level |
|---|---|
| 0–20 | Low Risk |
| 21–50 | Moderate Risk |
| 51–75 | High Risk |
| 76–100 | Critical Risk |

The risk score is calculated using configured assessment rules and weighted indicators.

## 🗄️ Database

WebGuard uses SQLite to maintain website scan history.

The database stores:
- Scan ID
- Website URL
- Hostname
- Risk score
- Risk level
- Scan timestamp
- Detailed analysis results

## ⚠️ Disclaimer

WebGuard is an educational prototype that provides heuristic website security assessments based on configured checks.

The reputation checker uses a local demonstration list and is not connected to a comprehensive threat intelligence service.

A low risk score or a domain not listed as suspicious does not guarantee that a website is safe.

Users should independently verify websites before sharing sensitive information.

## 🚀 Future Enhancements

- Integration with external threat intelligence APIs.
- Advanced phishing detection using machine learning.
- Improved domain reputation analysis.
- Automated periodic website monitoring.
- Enhanced security analytics and visualizations.

## 👩‍💻 Project Information

**Project Name:** WebGuard

**Domain:** Python Programming / Cybersecurity

**Application Type:** Interactive Website Security Assessment System

**Academic Context:** Advanced Python Programming Project
