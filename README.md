# PhishGuard

Phishing email (.eml) analyzer — FastAPI backend + React frontend.

## Run the backend
```
cd backend
python -m venv venv
source venv/bin/activate   # venv\Scripts\activate on Windows
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

## Run the frontend
```
cd frontend
npm install
npm run dev
```
Opens on http://localhost:5173, talks to the API at http://localhost:8000 (override via `.env` → `VITE_API_BASE`).

## Try it
Drop any `.eml` file onto the upload zone, or use `backend/test_parser.py`'s sample as a template for a phishing test message.
