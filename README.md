# Suspicious Website and URL Detection

A beginner-friendly college cybersecurity engineering project that inspects website links (URLs) using **passive, string-based heuristic checks** to identify suspicious patterns, calculate a transparent risk score (`0–100`), and classify each URL as **LOW**, **MEDIUM**, or **HIGH** risk.

> **Safety First:** This tool **never visits, opens, downloads, or connects to** any submitted URL. It analyzes the URL strictly as plain text.

---

## Disclaimer

This is an educational **heuristic analysis tool**. It looks for structural warning signs in the URL text itself. It cannot inspect live website content or guarantee whether a website is completely safe or malicious.

---

## Technologies Used

- **Frontend:** HTML5, CSS3, JavaScript (plus a React + Tailwind CSS preview dashboard for the live workspace)
- **Backend:** Python 3 & Flask (`app.py`, `detector.py`)
- **Testing:** Python `unittest` (`tests/test_detector.py`)
- **Deployment Ready:** `requirements.txt`, `Procfile`, `render.yaml`, and `gunicorn`

---

## Key Features

1. **URL Validation & Safe Error Handling:** Rejects empty strings, spaces, malformed hostnames, and non-web protocols (like `javascript:` or `ftp://`) cleanly without crashing.
2. **12 Defensive Heuristic Checks:**
   - Unencrypted `http://` protocol (`+15`)
   - Raw IP address or obfuscated numeric/hex IP host (`+35`)
   - Misleading `@` symbol in authority (`+30`)
   - Punycode (`xn--`) internationalized domain labels (`+30`)
   - Non-ASCII Unicode characters & mixed-script homograph spoofing (`+15` to `+35`)
   - Excessive subdomain chaining (`+20`)
   - Unusually long URL (`>75` chars `+15`, `>120` chars `+25`)
   - Misleading symbols (excessive hyphens, `//` redirect paths, heavy `%XX` encoding, embedded redirect URLs) (`+15`)
   - Non-standard port numbers (`+15`)
   - Frequently abused top-level domains like `.xyz`, `.tk`, `.top` (`+15`)
   - URL shortener services like `bit.ly`, `tinyurl.com` (`+15`)
   - Phishing lure keywords in deceptive domains or risky executable extensions (`+15`)
3. **Transparent Risk Classification:**
   - **LOW RISK:** `0 – 24` points
   - **MEDIUM RISK:** `25 – 54` points
   - **HIGH RISK:** `55 – 100` points
4. **Built-In Test Cases Lab:** Includes legitimate, suspicious, high-risk, and invalid URL test cases you can run individually or all at once from the dashboard.

---

## Project Structure (Explained Simply)

```text
├── app.py                  # Python Flask web server and JSON API routes
├── detector.py             # Core URL validation & 12-rule heuristic scoring engine
├── templates/
│   └── index.html          # HTML structure for the Flask dashboard
├── static/
│   ├── style.css           # Dark navy & blue cybersecurity styling
│   └── app.js              # JavaScript that calls /api/analyze and displays results
├── tests/
│   └── test_detector.py    # Automated unit tests for LOW, MEDIUM, HIGH, and INVALID cases
├── requirements.txt        # Python libraries needed (Flask, Gunicorn)
├── Procfile                # Start command for cloud platforms (Render/Heroku)
├── render.yaml             # One-click Render deployment configuration
├── server.ts               # Node/Express adapter used for live AI Studio preview
└── src/                    # React + Tailwind dashboard for the live preview
```

### How the Frontend and Backend Talk to Each Other

1. You type a URL into the input box and click **Analyse URL**.
2. The browser JavaScript sends a `POST /api/analyze` request containing `{ "url": "..." }` to the backend.
3. The backend passes the text to `detector.py`, which checks the URL structure without making any network requests.
4. The backend sends back a JSON response with the `risk_score`, `risk_level`, `anatomy`, and the exact list of triggered checks.
5. The frontend updates the risk meter, verdict, and breakdown table.

---

## How to Run Locally (Python Flask)

1. **Create and activate a virtual environment (recommended):**
   ```bash
   python3 -m venv venv
   source venv/bin/activate        # macOS / Linux
   # On Windows: venv\Scripts\activate
   ```
2. **Install Flask and Gunicorn:**
   ```bash
   pip install -r requirements.txt
   ```
3. **Start the Flask server:**
   ```bash
   python app.py
   ```
4. **Open in your browser:**
   Visit `http://127.0.0.1:5000`

---

## How to Run Automated Tests

Run the Python test suite to verify LOW, MEDIUM, HIGH, and INVALID URL cases:

```bash
python3 -m unittest discover -s tests -v
```

---

## How to Deploy (Render / Cloud Hosting)

This repository already includes `requirements.txt`, `Procfile`, and `render.yaml` for Python Flask hosting:

1. Push your code to GitHub (steps below).
2. Create a free account on **Render** (`render.com`).
3. Click **New +** → **Web Service** and connect your GitHub repository.
4. Render automatically detects `render.yaml` (`pip install -r requirements.txt` and `gunicorn app:app`).
5. Click **Deploy Web Service** to get a live public URL.

---

## How to Save This Project to GitHub

1. Create a new empty repository on GitHub (do not add a README there since this project already has one).
2. Open a terminal in this project folder and run:
   ```bash
   git init
   git add .
   git commit -m "Initial commit: Suspicious Website and URL Detection project"
   git branch -M main
   git remote add origin https://github.com/<your-username>/<your-repo-name>.git
   git push -u origin main
   ```
3. Refresh your GitHub repository page to verify all files are uploaded safely.
