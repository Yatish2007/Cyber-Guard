# CyberGuard AI

CyberGuard AI is a cybersecurity web application that helps users identify potentially malicious URLs, phishing attempts, and suspicious online content. It combines rule-based threat detection, webpage analysis, and external security reputation services to provide understandable risk assessments.

## Features

- **URL analysis:** Checks suspicious URLs for common phishing indicators.
- **Phishing detection:** Identifies deceptive domains, credential-related keywords, urgency cues, and possible brand impersonation.
- **Webpage analysis:** Examines accessible webpage content for suspicious elements.
- **Reputation checks:** Integrates VirusTotal and Google Safe Browsing when configured.
- **Risk assessment:** Classifies input based on detected warning signs and explains the results.
- **Cybersecurity awareness:** Helps users make more informed decisions about suspicious links.

## Tech Stack

| Layer | Technologies |
| --- | --- |
| Frontend | HTML, CSS, JavaScript |
| Backend | Python, FastAPI, Uvicorn |
| Security services | VirusTotal API, Google Safe Browsing API |
| Version control | Git, GitHub |

## Project Structure

```text
Cyber-Guard/
├── backend/
│   ├── analyzer.py
│   ├── brand_detector.py
│   ├── detection_engine.py
│   ├── main.py
│   ├── phishing.py
│   ├── requirements.txt
│   ├── url_validator.py
│   ├── webpage_analyzer.py
│   └── webpage_fetcher.py
├── frontend/
│   ├── index.html
│   ├── style.css
│   └── app.js
├── .gitignore
└── README.md
```

## How It Works

1. The user enters a suspicious URL or content into the analyzer.
2. The frontend sends the input to the FastAPI backend.
3. The backend validates URLs and checks for phishing indicators.
4. When available, webpage analysis and external security services provide additional signals.
5. The detection engine combines the findings into a risk assessment.
6. The frontend displays the result and detected security warnings.

## Getting Started

### Prerequisites

- Python 3
- Git
- A modern web browser
- API keys for VirusTotal and Google Safe Browsing (for external reputation checks)

### 1. Clone the Repository

```bash
git clone https://github.com/Yatish2007/Cyber-Guard.git
cd Cyber-Guard
```

### 2. Set Up the Backend (Windows PowerShell)

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Create a local `.env` file inside `backend/` and configure the API keys using the environment variable names expected by the backend code. Do not commit the `.env` file or include secret keys in the frontend.

### 3. Start the Backend

```powershell
python -m uvicorn main:app --reload
```

- API: `http://127.0.0.1:8000`
- Health check: `http://127.0.0.1:8000/health`
- Interactive API documentation: `http://127.0.0.1:8000/docs`

### 4. Start the Frontend

Open a second terminal from the project root:

```powershell
cd frontend
python -m http.server 5500
```

Open `http://localhost:5500` in your browser. Ensure the backend URL in `frontend/app.js` points to the running FastAPI server and that the backend permits the frontend origin.

## API Overview

| Method | Endpoint | Description |
| --- | --- | --- |
| GET | `/health` | Checks backend availability |
| POST | `/api/analyze` | Analyzes submitted content |

See the interactive API documentation for the current request schema and supported categories.

## Deployment

Planned deployment:

- **Backend:** Render (FastAPI)
- **Frontend:** Vercel (static HTML, CSS and JavaScript)

Configure API keys as backend environment variables, set production CORS origins, and update the frontend API URL to the deployed HTTPS backend. A public scanner should enforce request limits, safe URL validation (including redirects), and abuse protections before going live.

## Security and Limitations

CyberGuard AI is an educational and defensive cybersecurity project. Risk assessments are based on available signals; a low-risk result does not guarantee that a website is safe. External API limits, network availability, and inaccessible webpages may affect the results. Never enter passwords or other sensitive personal information into the analyzer.

## Developer

**Yatish G K**  
Information Science and Engineering  
M S Engineering College, Bengaluru

GitHub: [Yatish2007](https://github.com/Yatish2007)
