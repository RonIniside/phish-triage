import os
import base64
import requests
from dotenv import load_dotenv
from groq import Groq

# 1. SETUP & KEYS
load_dotenv()

# Make sure THESE TWO LINES are here:
VT_KEY = os.getenv("VT_API_KEY")
GROQ_KEY = os.getenv("GROQ_API_KEY")

# Safety Check: If these print "None", your .env file isn't being read!
if not VT_KEY or not GROQ_KEY:
    print("❌ Error: Missing API keys. Check your .env file.")
    exit()

client = Groq(api_key=GROQ_KEY)

def get_vt_stats(url):
    """Fetches analysis stats from VirusTotal API v3"""
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    headers = {"x-apikey": VT_KEY}
    response = requests.get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers=headers)
    
    if response.status_code == 200:
        return response.json()['data']['attributes']['last_analysis_stats']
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

    # Using Llama-3.3-70b-versatile for high speed and accuracy
    completion = client.chat.completions.create(
        model="llama-3.3-70b-versatile",
        messages=[{"role": "user", "content": prompt}],
        temperature=0.1 # Low temperature for consistent, professional output
    )
    return completion.choices[0].message.content

if __name__ == "__main__":
    print("\n--- 🛡️ SOC Phish-Triage Tool (Powered by Groq) ---")
    suspicious_url = input("Enter URL to analyze: ").strip()
    
    if suspicious_url:
        vt_data = get_vt_stats(suspicious_url)
        if vt_data:
            verdict = get_ai_verdict(suspicious_url, vt_data)
            print("\n" + "="*40)
            print(verdict)
            print("="*40)
        else:
            print("❌ Error: Could not retrieve data from VirusTotal.")