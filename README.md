# 🛡️ Phish-Triage

Phish-Triage is a modern, AI-powered SOC dashboard designed for rapid analysis of suspicious URLs. By combining the threat intelligence of **VirusTotal** with the analytical power of **Groq (Llama-3.3-70b)**, Phish-Triage provides automated verdicts and actionable risk assessments for security analysts.

![Dashboard Preview](C:\Users\RONROY\.gemini\antigravity\brain\ed66bc5b-fc1e-4800-93c7-021e8c131bf3\multi_url_analysis_result_1773354951075.png)

## 🚀 Features

- **Bulk Analysis**: Analyze up to 10 URLs simultaneously.
- **Concurrent Processing**: Backend utilizes `asyncio` for high-performance parallel analysis.
- **AI Intelligence Reports**: Get human-readable security assessments, risk levels (1-10), and recommended actions.
- **VirusTotal Integration**: View raw detection stats (Malicious, Suspicious, Harmless) at a glance.
- **Premium UI**: Sleek, glassmorphic dark-mode dashboard built with React and Vite.

## 🛠️ Tech Stack

- **Frontend**: React, Vite, Vanilla CSS.
- **Backend**: FastAPI, Uvicorn, Pydantic.
- **Intelligence**: Groq AI (Llama-3.3-70b), VirusTotal API v3.

## 📦 Installation

### Prerequisites
- Python 3.8+
- Node.js & npm

### 1. Clone & Setup Backend
```bash
git clone <your-repo-url>
cd Phish-Triage
pip install -r requirements.txt
```

### 2. Configure Environment
Create a `.env` file in the root directory:
```env
VT_API_KEY=your_virustotal_api_key
GROQ_API_KEY=your_groq_api_key
```

### 3. Setup Frontend
```bash
cd frontend
npm install
```

## 🏃 Running the Application

### Start the API
In the root directory:
```bash
python api.py
```
*API will run at `http://localhost:8000`*

### Start the Dashboard
In the `frontend` directory:
```bash
npm run dev
```
*Dashboard will be available at `http://localhost:5173`*

## 🛡️ Usage
1. Open the dashboard in your browser.
2. Paste one or more URLs into the analysis field (one per line).
3. Click **Analyze URLs** to generate the AI intelligence reports.

---
*Created with ❤️ for SOC Analysts.*
