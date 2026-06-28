# TrustLens — AI-Powered Website Trust Assessment Platform

TrustLens is a premium, production-quality cybersecurity web application designed to evaluate the safety, authenticity, and cryptographic parameters of any website URL. Developed as a showcase for the IBM Cybersecurity Internship Program, the platform executes multiple diagnostics vectors, generates a mathematical trust rating (0–100), and compiles an automated security report PDF.

---

## 🚀 Key Features

* **SSL/TLS Certificate Audit:** Performs deep connection handshakes on port 443 to audit validity windows, cryptographic signature keys, authority issuers (CA), and expiration states.
* **Domain Tenure Scraper:** Queries WHOIS registries to evaluate registration age. Newly registered domains under 90 days are flagged as high risk.
* **Network Port Scanner:** Runs socket diagnostics to check active listening ports (80, 443, 21, 22, 8080) with latency calculation.
* **IP Geolocation & ISP Lookup:** Resolves hostname domains to IP addresses and queries geocoded databases to track network hosts and ISPs.
* **Multidimensional AI Trust Score Engine:** Feeds diagnostic outputs through a custom rule model to grade safety risk levels (Low, Medium, High, Critical).
* **Dynamic Threat Intel Integrations:** Built-in hooks for VirusTotal v3 and Google Safe Browsing Lookup APIs to capture malicious listings.
* **In-Memory PDF Generation:** Clean, presentation-ready PDF certification reports downloadable directly from the diagnostic HUD.
* **Futuristic Glassmorphic Interface:** A dark cyber-theme dashboard styled with `Orbitron` & `Poppins` typography, active loading console logging, SVG HUD progress rings, and standard mobile responsiveness.

---

## 🛠 Tech Stack

### Frontend
- **HTML5 & CSS3:** Modern glassmorphism, responsive grid grids, glowing hover effects, keyframes animations.
- **Vanilla JavaScript (ES6):** HTML5 Canvas interactive particle nodes background, SVG animations, drawer triggers, asynchronous post-requests.
- **FontAwesome & Google Fonts:** High fidelity icons, typography layouts.

### Backend
- **Python Flask:** Lightweight microframework serving backend API logic.
- **python-whois & ssl / socket:** Native system networking and WHOIS query interfaces.
- **Requests:** Synchronous IP lookup and API integrations.
- **ReportLab:** Dynamically compiles vector-drawn document pages completely in-memory.

---

## 📂 Folder Structure

```text
TrustLens/
├── index.html        # Main landing page & dashboard structure
├── style.css         # Glassmorphic cyber theme stylesheet
├── script.js        # Canvas background, API fetching, HUD animations
├── app.py            # Python Flask backend & logic engine
├── requirements.txt  # Python package dependencies
├── README.md         # Professional platform documentation
├── assets/           # Application media assets
├── static/           # Static asset directory (served from root)
└── templates/        # Template files directory (served from root)
```

---

## ⚙ Installation & Setup

1. **Clone the Repository:**
   ```bash
   git clone https://github.com/your-username/TrustLens.git
   cd TrustLens
   ```

2. **Install Python Packages:**
   Ensure Python 3.8+ is installed on your system. Run:
   ```bash
   pip install -r requirements.txt
   ```

3. **Configure Optional API Keys (Threat Intelligence):**
   * **Backend:** Set keys as environment variables:
     ```powershell
     # Windows PowerShell
     $env:VIRUSTOTAL_API_KEY="your_virustotal_key"
     $env:SAFE_BROWSING_API_KEY="your_google_safe_browsing_key"
     ```
   * **Frontend Interface:** Click the gear icon (`⚙`) in the header navigation bar to open the **API Configuration** drawer and enter keys directly. These keys save locally in `localStorage` and pass via custom request headers.

4. **Launch the Server:**
   ```bash
   python app.py
   ```
   The local Flask development server will launch at: `http://127.0.0.1:5000`

---

## 📈 Trust Rating Engine Score Matrix

Our scoring system uses a base rating model updated according to six vectors:
1. **Network Online Status:** `+15` points (with `+5` bonus for latency < 350ms).
2. **HTTPS Redirection Support:** `+15` points.
3. **Valid SSL/TLS Certificate:** `+20` points (with `+5` bonus for valid window > 30 days).
4. **Domain Lifespan Tenure:**
   - Over 10 years: `+25` points
   - Over 5 years: `+20` points
   - Over 2 years: `+15` points
   - Over 1 year: `+10` points
   - Over 90 days: `+5` points
   - Under 90 days: `-15` penalty points
5. **WHOIS Data completeness:** `+10` points if registrar details exist.
6. **Reputational Flag Audits:**
   - Standard TLD: `+5` points | Suspicious TLD (.xyz, .top, .site, etc.): `-15` points.
   - Safe keywords: `+5` points | High-risk Phishing terms (login, bank, wallet, etc.): `-20` points.
   - VirusTotal or Safe Browsing signature match: `-50` points.

---

## 🛡 License

This project is developed for the IBM Cybersecurity Internship Program. It is open-source and released under the MIT License.
