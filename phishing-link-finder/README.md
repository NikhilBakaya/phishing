# Phishing link finder

## Run on your computer
    cd backend
    pip install -r requirements.txt
    export VT_API_KEY=your_key      # PowerShell: $env:VT_API_KEY="your_key"
    python app.py
Open http://localhost:5000

## Deploy
1. Push this folder to GitHub.
2. Render: New > Web Service. Root directory: backend (keep the whole repo checked out).
   Build: pip install -r requirements.txt
   Start: gunicorn app:app
   Environment variable: VT_API_KEY = your key
3. Put your Render address in netlify.toml and push.
4. Netlify: import the same repo. No key is needed there.

## Limits
- The free VirusTotal API allows 4 requests a minute, 500 a day, and is not for commercial use.
- Links you submit are shared with VirusTotal.
- A sleeping free Render service can make the first check fail. Try again.
