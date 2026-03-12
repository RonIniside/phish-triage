import os
import base64
import requests
import asyncio
from typing import List
from dotenv import load_dotenv
from groq import Groq
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

# 1. SETUP & KEYS
load_dotenv()

VT_KEY = os.getenv("VT_API_KEY")
GROQ_KEY = os.getenv("GROQ_API_KEY")

if not VT_KEY or not GROQ_KEY:
    raise RuntimeError("Missing API keys. Check your .env file.")

client = Groq(api_key=GROQ_KEY)

app = FastAPI(title="Phish-Triage API")

# Enable CORS for frontend communication
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class AnalysisRequest(BaseModel):
    urls: List[str]

def get_vt_stats(url):
    """Fetches analysis stats from VirusTotal API v3"""
    try:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        headers = {"x-apikey": VT_KEY}
        response = requests.get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers=headers)
        
        if response.status_code == 200:
            return response.json()['data']['attributes']['last_analysis_stats']
    except Exception as e:
        print(f"VT Error for {url}: {e}")
    return None

def get_ai_verdict(url, stats):
    """Sends stats to Groq for a professional security assessment"""
    prompt = f"""
    You are a SOC Analyst. Analyze these VirusTotal stats for the URL: {url}
    Stats: {stats}
    
    Provide a concise report:
    - VERDICT: (MALICIOUS / SUSPICIOUS / CLEAN)
    - RISK LEVEL: (1-10)
    - RECOMMENDED ACTION: (e.g., Block at Firewall, Ignore, or Further Investigation)
    """

    try:
        completion = client.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[{"role": "user", "content": prompt}],
            temperature=0.1
        )
        return completion.choices[0].message.content
    except Exception as e:
        return f"AI Analysis Error: {str(e)}"

async def analyze_single_url(url: str):
    """Worker to analyze a single URL"""
    # Run synchronous IO in a thread pool to avoid blocking the event loop
    loop = asyncio.get_event_loop()
    vt_data = await loop.run_in_executor(None, get_vt_stats, url)
    
    if not vt_data:
        return {
            "url": url,
            "error": "Could not retrieve data from VirusTotal",
            "stats": None,
            "verdict": "ERROR"
        }
    
    verdict_text = await loop.run_in_executor(None, get_ai_verdict, url, vt_data)
    
    return {
        "url": url,
        "stats": vt_data,
        "verdict": verdict_text
    }

@app.post("/analyze")
async def analyze_urls(request: AnalysisRequest):
    urls = [u.strip() for u in request.urls if u.strip()]
    if not urls:
        raise HTTPException(status_code=400, detail="At least one valid URL is required")
    
    # Process limited number of URLs to prevent rate limiting / timeouts
    if len(urls) > 10:
         raise HTTPException(status_code=400, detail="Maximum 10 URLs per request")

    tasks = [analyze_single_url(url) for url in urls]
    results = await asyncio.gather(*tasks)
    
    return results

@app.get("/health")
async def health_check():
    return {"status": "healthy"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
