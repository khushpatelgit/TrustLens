import os
import re
import socket
import ssl
import time
import datetime
import urllib.parse
from urllib.parse import urlparse
import io
import requests
import whois
from flask import Flask, request, jsonify, render_template, send_file
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from reportlab.platypus import SimpleDocTemplate

app = Flask(__name__, template_folder='.', static_folder='.', static_url_path='')

# ---------------------------------------------------------
# Helper Functions for Security Diagnostics
# ---------------------------------------------------------

def sanitize_and_parse_url(input_url):
    """
    Cleans the input URL and returns the parsed netloc (domain) and cleaned URL.
    """
    url = input_url.strip()
    if not url:
        return None, None

    # Handle domain-only entries (e.g. google.com -> https://google.com)
    if not url.startswith('http://') and not url.startswith('https://'):
        cleaned_url = 'https://' + url
    else:
        cleaned_url = url

    try:
        parsed = urlparse(cleaned_url)
        # Extract netloc and remove port if present
        hostname = parsed.hostname or parsed.netloc.split(':')[0]
        return hostname, cleaned_url
    except Exception:
        return None, None

def check_reachability_and_latency(hostname):
    """
    Verifies if the host is reachable and measures latency (response time).
    """
    headers = {"User-Agent": "TrustLens-Security-Scanner/1.0"}
    start_time = time.time()
    
    # Try https first
    try:
        r = requests.get(f"https://{hostname}", timeout=4, headers=headers, allow_redirects=True)
        elapsed = int((time.time() - start_time) * 1000)
        return True, f"{elapsed} ms", elapsed, "Enabled"
    except Exception:
        # Try http if https fails
        try:
            start_time = time.time()
            r = requests.get(f"http://{hostname}", timeout=4, headers=headers, allow_redirects=True)
            elapsed = int((time.time() - start_time) * 1000)
            return True, f"{elapsed} ms", elapsed, "Disabled"
        except Exception:
            return False, "N/A", None, "Disabled"

def check_open_ports(hostname):
    """
    Quickly scans common ports with low timeouts to avoid freezing.
    """
    ports = [80, 443, 21, 22, 8080]
    open_ports = []
    for port in ports:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.6)
                result = s.connect_ex((hostname, port))
                if result == 0:
                    open_ports.append(port)
        except Exception:
            pass
    return open_ports

def perform_ssl_check(hostname):
    """
    Verifies SSL certificate details, including issuer, expiry, and days remaining.
    """
    context = ssl.create_default_context()
    cert_details = {
        "valid": False,
        "status_text": "No SSL Certificate Detected",
        "issuer": "N/A",
        "expiry_date": "N/A",
        "days_remaining": 0
    }

    # Attempt to connect to port 443 with standard validation
    try:
        with socket.create_connection((hostname, 443), timeout=3) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                if cert:
                    cert_details["valid"] = True
                    cert_details["status_text"] = "Valid SSL Certificate"
                    
                    # Parse issuer organization or common name
                    issuer_tuple = cert.get('issuer', ())
                    cert_details["issuer"] = extract_issuer_name(issuer_tuple)
                    
                    # Parse expiration date
                    not_after_str = cert.get('notAfter')
                    if not_after_str:
                        expiry = datetime.datetime.strptime(not_after_str, '%b %d %H:%M:%S %Y %Z')
                        cert_details["expiry_date"] = expiry.strftime('%Y-%m-%d')
                        delta = expiry - datetime.datetime.utcnow()
                        cert_details["days_remaining"] = max(0, delta.days)
                    return cert_details
    except Exception as e:
        # Certificate might be expired or self-signed. Try to diagnose.
        error_msg = str(e)
        unverified_context = ssl._create_unverified_context()
        try:
            with socket.create_connection((hostname, 443), timeout=3) as sock:
                with unverified_context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    # Connection succeeded with unverified context. Cert is invalid but present.
                    cert_details["valid"] = False
                    if "expired" in error_msg.lower():
                        cert_details["status_text"] = "Invalid Certificate (Expired)"
                    elif "self signed" in error_msg.lower() or "self-signed" in error_msg.lower():
                        cert_details["status_text"] = "Invalid Certificate (Self-Signed)"
                    elif "hostname" in error_msg.lower() or "match" in error_msg.lower():
                        cert_details["status_text"] = "Invalid Certificate (Hostname Mismatch)"
                    else:
                        cert_details["status_text"] = "Invalid Certificate (Validation Failed)"
        except Exception:
            # Port 443 closed or connection refused
            cert_details["valid"] = False
            cert_details["status_text"] = "No SSL/TLS Service on Port 443"
            
    return cert_details

def extract_issuer_name(issuer_tuple):
    # Search for organizationName
    for item in issuer_tuple:
        for rdn in item:
            if len(rdn) >= 2 and rdn[0] == 'organizationName':
                return rdn[1]
    # Fallback to commonName
    for item in issuer_tuple:
        for rdn in item:
            if len(rdn) >= 2 and rdn[0] == 'commonName':
                return rdn[1]
    return "Unknown Issuer"

def perform_whois_lookup(domain):
    """
    Performs a WHOIS database query for the domain and extracts ownership dates.
    """
    whois_data = {
        "success": False,
        "registrar": "N/A",
        "creation_date": "N/A",
        "expiry_date": "N/A",
        "organization": "N/A",
        "country": "N/A",
        "domain_age": "Unknown (WHOIS private or failed)",
        "age_days": 0
    }

    try:
        w = whois.whois(domain)
        if not w or not w.domain_name:
            # WHOIS output empty/invalid
            return whois_data

        whois_data["success"] = True
        
        # Registrar
        reg = w.get('registrar')
        whois_data["registrar"] = reg[0] if isinstance(reg, list) else (reg or "N/A")
        
        # Organization
        org = w.get('org') or w.get('organization')
        whois_data["organization"] = org[0] if isinstance(org, list) else (org or "N/A")
        
        # Country
        country = w.get('country')
        whois_data["country"] = country[0] if isinstance(country, list) else (country or "N/A")

        # Parse creation & expiration dates
        def clean_date(d):
            if not d:
                return None
            if isinstance(d, list):
                d = d[0]
            if isinstance(d, datetime.datetime):
                return d.replace(tzinfo=None)
            if isinstance(d, str):
                # Try common whois formats
                for fmt in ('%Y-%m-%d', '%Y-%m-%dT%H:%M:%S', '%d-%b-%Y', '%Y/%m/%d'):
                    try:
                        return datetime.datetime.strptime(d.split()[0], fmt)
                    except (ValueError, IndexError):
                        continue
            return None

        c_date = clean_date(w.get('creation_date'))
        e_date = clean_date(w.get('expiration_date'))

        if c_date:
            whois_data["creation_date"] = c_date.strftime('%Y-%m-%d')
            delta = datetime.datetime.now() - c_date
            whois_data["age_days"] = delta.days
            
            years = delta.days // 365
            months = (delta.days % 365) // 30
            if years > 0:
                whois_data["domain_age"] = f"{years} years, {months} months"
            else:
                whois_data["domain_age"] = f"{months} months"
        
        if e_date:
            whois_data["expiry_date"] = e_date.strftime('%Y-%m-%d')

    except Exception:
        # Graceful error handling for missing WHOIS database queries
        whois_data["success"] = False

    return whois_data

def get_ip_and_hosting(hostname):
    """
    Resolves the domain IP and retrieves ISP (hosting provider) details.
    """
    ip_address = "N/A"
    isp = "N/A"
    try:
        ip_address = socket.gethostbyname(hostname)
        # Query free ip-api.com (no API key required)
        response = requests.get(f"http://ip-api.com/json/{ip_address}", timeout=3)
        if response.status_code == 200:
            data = response.json()
            if data.get('status') == 'success':
                isp = data.get('isp') or data.get('org') or "N/A"
    except Exception:
        pass
    return ip_address, isp

# ---------------------------------------------------------
# Integrations (VirusTotal and Google Safe Browsing)
# ---------------------------------------------------------

def check_virustotal(domain, api_key):
    """
    Queries VirusTotal v3 Domain API.
    """
    vt_result = {"available": False, "malicious": 0, "suspicious": 0, "clean": 0, "ratio": "0/0"}
    if not api_key:
        return vt_result

    try:
        url = f"https://www.virustotal.com/api/v3/domains/{domain}"
        headers = {"x-apikey": api_key}
        response = requests.get(url, headers=headers, timeout=4)
        if response.status_code == 200:
            data = response.json()
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            harmless = stats.get("harmless", 0) + stats.get("undetected", 0)
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            total = harmless + malicious + suspicious
            
            vt_result = {
                "available": True,
                "malicious": malicious,
                "suspicious": suspicious,
                "clean": harmless,
                "ratio": f"{malicious}/{total}" if total > 0 else "0/0"
            }
    except Exception:
        pass
    return vt_result

def check_google_safe_browsing(domain, api_key):
    """
    Queries Google Safe Browsing Lookup API (v4).
    """
    sb_result = {"available": False, "status": "Clean"}
    if not api_key:
        return sb_result

    try:
        url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
        payload = {
            "client": {"clientId": "trustlens", "clientVersion": "1.0.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [
                    {"url": f"http://{domain}"},
                    {"url": f"https://{domain}"}
                ]
            }
        }
        response = requests.post(url, json=payload, timeout=4)
        if response.status_code == 200:
            data = response.json()
            matches = data.get("matches", [])
            sb_result["available"] = True
            if matches:
                # Flagged by Google
                threat_type = matches[0].get("threatType", "MALICIOUS")
                sb_result["status"] = f"Flagged ({threat_type})"
            else:
                sb_result["status"] = "Clean"
    except Exception:
        pass
    return sb_result

# ---------------------------------------------------------
# Trust Score & AI Recommendation System
# ---------------------------------------------------------

def calculate_trust_score(https_status, ssl_details, whois_details, reachability, latency_ms, hostname, vt_data, sb_data):
    score = 0
    reasons = []
    deductions = []
    
    # 1. Reachability (Max 15 points)
    if reachability:
        score += 15
        reasons.append("Website is online & reachable (+15)")
        # Response time bonus
        if latency_ms and latency_ms < 350:
            score += 5
            reasons.append("Excellent server response time (< 350ms) (+5)")
    else:
        deductions.append("Website is unreachable or offline (0/15 points)")
        
    # 2. HTTPS (Max 15 points)
    if https_status == "Enabled":
        score += 15
        reasons.append("HTTPS is enabled (+15)")
    else:
        deductions.append("HTTPS is disabled; connections are not secure (-15)")
        
    # 3. SSL Validity (Max 25 points)
    if ssl_details["valid"]:
        score += 20
        reasons.append("Valid SSL/TLS Certificate (+20)")
        if ssl_details["days_remaining"] > 30:
            score += 5
            reasons.append("SSL Certificate has a safe expiration window (> 30 days) (+5)")
    else:
        deductions.append("SSL/TLS Certificate is missing or invalid (-25)")
        
    # 4. Domain Age (Max 25 points)
    age_days = whois_details.get("age_days", 0)
    if whois_details.get("success", False):
        if age_days > 10 * 365:
            score += 25
            reasons.append("Domain has a highly mature registration history (> 10 years) (+25)")
        elif age_days > 5 * 365:
            score += 20
            reasons.append("Domain has a well-established history (> 5 years) (+20)")
        elif age_days > 2 * 365:
            score += 15
            reasons.append("Domain is mature (> 2 years) (+15)")
        elif age_days > 1 * 365:
            score += 10
            reasons.append("Domain is relatively established (> 1 year) (+10)")
        elif age_days > 90:
            score += 5
            reasons.append("Domain is new (< 1 year) (+5)")
        else:
            deductions.append("Domain is brand new, recently registered within 90 days (-15)")
    else:
        # Default minimum domain trust score addition
        score += 5
        deductions.append("Domain registry records (WHOIS) are private or unavailable")
        
    # 5. WHOIS Organization detail verified (Max 10 points)
    if whois_details.get("success", False):
        if whois_details.get("registrar") != "N/A":
            score += 10
            reasons.append("Registrar details verified in global database (+10)")
        else:
            deductions.append("Missing registrar WHOIS information")
            
    # 6. Cyber Reputation Risk assessments (Deductions & security flags)
    domain_lower = hostname.lower()
    
    # Suspicious TLD check
    suspicious_tlds = ['.xyz', '.top', '.work', '.click', '.gq', '.tk', '.ml', '.cf', '.ga', '.date', '.loan', '.download', '.site']
    has_susp_tld = any(domain_lower.endswith(tld) for tld in suspicious_tlds)
    if has_susp_tld:
        score -= 15
        deductions.append("Uses a high-risk generic top-level domain (gTLD) (-15)")
    else:
        score += 5
        reasons.append("Uses a standard, reputable domain extension (+5)")
        
    # Phishing indicators check
    phishing_keywords = ['login', 'verify', 'signin', 'secure', 'bank', 'free', 'gift', 'paypal', 'netflix', 'update', 'account', 'support', 'billing', 'wallet']
    has_phishing_kws = [kw for kw in phishing_keywords if kw in domain_lower]
    if has_phishing_kws:
        score -= 20
        deductions.append(f"Domain contains high-risk phishing keywords: '{has_phishing_kws[0]}' (-20)")
    else:
        score += 5
        reasons.append("Domain contains no flagged phishing keywords (+5)")
        
    # Third-party Threat API overrides
    if vt_data.get("available") and vt_data.get("malicious", 0) > 0:
        score -= 50
        deductions.append(f"VirusTotal detected threat signals ({vt_data['malicious']} engines flagged) (-50)")
        
    if sb_data.get("available") and "Flagged" in sb_data.get("status", ""):
        score -= 50
        deductions.append("Google Safe Browsing flagged the site as dangerous (-50)")

    # Ensure range boundaries [0, 100]
    score = max(0, min(100, score))
    
    # Classify rating status and risk level
    if score >= 85:
        status = "Highly Trusted"
        risk_level = "Low"
    elif score >= 65:
        status = "Trusted"
        risk_level = "Low"
    elif score >= 45:
        status = "Suspicious"
        risk_level = "Medium"
    elif score >= 25:
        status = "Unsafe"
        risk_level = "High"
    else:
        status = "Dangerous / Phishing"
        risk_level = "Critical"
        
    return score, status, risk_level, reasons, deductions

def generate_ai_recommendation(score, status, risk_level, https_status, ssl_details, whois_details, hostname, deductions):
    """
    Generates a structured, human-readable safety write-up.
    """
    if risk_level == "Low":
        rec = f"**{hostname}** is verified to be secure and trustworthy. It implements strong HTTPS encryption with a valid SSL certificate issued by {ssl_details['issuer']}. The domain has an established tenure of {whois_details['domain_age']} with verified WHOIS registration details. The connection is secure, and there are no indicators of malicious activity."
    elif risk_level == "Medium":
        rec = f"Caution is advised when browsing **{hostname}**. While the site was reachable, it has minor risk vulnerabilities. "
        if https_status != "Enabled" or not ssl_details["valid"]:
            rec += "Critically, the site does not enforce secure HTTPS encryption, meaning text, passwords, and billing information entered on this site could be intercepted by third parties. "
        if whois_details.get("age_days", 0) < 180 and whois_details.get("success"):
            rec += f"Furthermore, the domain is relatively new ({whois_details['domain_age']}), a standard signature of temporary landing pages and cyber campaigns. "
        if "phishing" in " ".join(deductions).lower():
            rec += "The domain name contains high-risk keywords associated with banking or security portals. "
        rec += "Verify the website's authenticity before sharing any credentials or billing details."
    elif risk_level == "High":
        rec = f"**WARNING:** **{hostname}** has high-risk security flaws and could be malicious. "
        risk_points = [d for d in deductions if '-' in d or 'unreachable' in d.lower() or 'expired' in d.lower()]
        if risk_points:
            rec += "Key security alerts: " + "; ".join(risk_points[:3]) + ". "
        rec += "The combination of these critical findings indicates a high likelihood of a fraudulent or compromised page. We strongly advise you to close the browser tab and avoid interaction."
    else: # Critical
        rec = f"**CRITICAL DANGER:** **{hostname}** is flagged as extremely dangerous. "
        threats = [d for d in deductions if 'virustotal' in d.lower() or 'safe browsing' in d.lower() or 'malicious' in d.lower()]
        if threats:
            rec += "Security details: " + ". ".join(threats) + ". "
        else:
            rec += "This site lacks encryption, uses a suspicious domain configuration, and exhibits signatures of active scams. "
        rec += "**DO NOT ENTER PERSONAL DATA OR CARD CREDENTIALS.** Immediate action is required to avoid phishing or malware infection."
        
    return rec

# ---------------------------------------------------------
# Dynamic PDF Generator using ReportLab
# ---------------------------------------------------------

class NumberedCanvas(canvas.Canvas):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_elements(num_pages)
            super().showPage()
        super().save()

    def draw_page_elements(self, page_count):
        self.saveState()
        self.setFont("Helvetica", 9)
        self.setFillColor(colors.HexColor("#7F8C8D"))
        
        # Header (pages 2+)
        if self._pageNumber > 1:
            self.drawString(54, 750, "TrustLens Security Diagnostics & Trust Assessment Report")
            self.setStrokeColor(colors.HexColor("#BDC3C7"))
            self.setLineWidth(0.5)
            self.line(54, 742, 558, 742)
            
        # Footer (all pages)
        page_text = f"Page {self._pageNumber} of {page_count}"
        self.drawRightString(558, 40, page_text)
        self.drawString(54, 40, "CONFIDENTIAL — GENERATED BY TRUSTLENS SECURE SHIELD API")
        self.setStrokeColor(colors.HexColor("#BDC3C7"))
        self.setLineWidth(0.5)
        self.line(54, 52, 558, 52)
        
        self.restoreState()

def create_pdf_report(data):
    buffer = io.BytesIO()
    # Margins: 0.75 in (54 pt)
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        leftMargin=54,
        rightMargin=54,
        topMargin=54,
        bottomMargin=72
    )

    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import Paragraph, Spacer, Table, TableStyle
    
    styles = getSampleStyleSheet()
    
    # Palette
    card_bg = colors.HexColor('#10253F')
    primary_cyan = colors.HexColor('#00E5FF')
    accent_green = colors.HexColor('#00FF99')
    warning_orange = colors.HexColor('#FF8C00')
    danger_red = colors.HexColor('#FF3366')
    text_dark = colors.HexColor('#2C3E50')
    text_light = colors.HexColor('#FFFFFF')

    # Custom styles
    styles.add(ParagraphStyle(
        'DocTitle',
        fontName='Helvetica-Bold',
        fontSize=22,
        leading=26,
        textColor=colors.HexColor('#10253F'),
        spaceAfter=10
    ))
    
    styles.add(ParagraphStyle(
        'SectionHeader',
        fontName='Helvetica-Bold',
        fontSize=13,
        leading=16,
        textColor=colors.HexColor('#10253F'),
        spaceBefore=14,
        spaceAfter=8,
        keepWithNext=True
    ))

    styles.add(ParagraphStyle(
        'ScoreStyle',
        fontName='Helvetica-Bold',
        fontSize=38,
        leading=44,
        textColor=primary_cyan,
        alignment=1
    ))
    
    styles.add(ParagraphStyle(
        'RatingStyle',
        fontName='Helvetica-Bold',
        fontSize=16,
        leading=20,
        alignment=1
    ))

    story = []
    
    # Banner
    banner_data = [
        [
            Paragraph("<b>🛡 TRUSTLENS SECURITY SYSTEM</b>", ParagraphStyle('LogoText', fontName='Helvetica-Bold', fontSize=18, textColor=text_light)),
            Paragraph("AI POWERED AUDITING PLATFORM", ParagraphStyle('SubText', fontName='Helvetica', fontSize=8, textColor=primary_cyan, alignment=2))
        ]
    ]
    banner_table = Table(banner_data, colWidths=[250, 254])
    banner_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), card_bg),
        ('PADDING', (0,0), (-1,-1), 12),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ('BOTTOMPADDING', (0,0), (-1,-1), 12),
    ]))
    story.append(banner_table)
    story.append(Spacer(1, 15))
    
    # Title
    story.append(Paragraph(f"Digital Trust Audit Report: {data.get('url')}", styles['DocTitle']))
    
    # Score & Risk Box
    risk = data.get('risk_level', 'Unknown')
    risk_color = accent_green
    if risk in ['Critical', 'High']:
        risk_color = danger_red
    elif risk == 'Medium':
        risk_color = warning_orange
        
    rating_markup = f"<font color='{risk_color.hexval()}'>{data.get('status', 'Unknown')}</font>"
    
    score_p = Paragraph(f"{data.get('score', 0)} / 100", styles['ScoreStyle'])
    status_p = Paragraph(f"Assessment: {rating_markup} &nbsp;|&nbsp; Threat Level: {risk}", styles['RatingStyle'])
    
    score_card_data = [[score_p], [status_p]]
    score_table = Table(score_card_data, colWidths=[504])
    score_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), card_bg),
        ('PADDING', (0,0), (-1,-1), 12),
        ('ALIGN', (0,0), (-1,-1), 'CENTER'),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
    ]))
    story.append(score_table)
    story.append(Spacer(1, 15))
    
    # Metadata Table
    lbl_style = ParagraphStyle('Lbl', fontName='Helvetica-Bold', fontSize=8.5, textColor=colors.HexColor('#7F8C8D'))
    val_style = ParagraphStyle('Val', fontName='Helvetica', fontSize=8.5, textColor=text_dark)
    
    scan_date = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    metadata = [
        [Paragraph("Target Hostname", lbl_style), Paragraph(data.get('hostname', ''), val_style),
         Paragraph("Analysis Date", lbl_style), Paragraph(scan_date, val_style)],
        [Paragraph("Resolved IP", lbl_style), Paragraph(data.get('ip_address', 'N/A'), val_style),
         Paragraph("Hosting Provider", lbl_style), Paragraph(data.get('hosting_provider', 'N/A'), val_style)],
        [Paragraph("Response Time", lbl_style), Paragraph(data.get('response_time', 'N/A'), val_style),
         Paragraph("Reachability", lbl_style), Paragraph(data.get('reachability', 'N/A'), val_style)]
    ]
    meta_table = Table(metadata, colWidths=[100, 152, 100, 152])
    meta_table.setStyle(TableStyle([
        ('BOX', (0,0), (-1,-1), 0.5, colors.HexColor("#BDC3C7")),
        ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor("#BDC3C7")),
        ('PADDING', (0,0), (-1,-1), 6),
        ('BACKGROUND', (0,0), (0,-1), colors.HexColor("#F8F9F9")),
        ('BACKGROUND', (2,0), (2,-1), colors.HexColor("#F8F9F9")),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 12))
    
    # Recommendation Section
    story.append(Paragraph("AI-Generated Recommendation", styles['SectionHeader']))
    rec_style = ParagraphStyle('RecText', fontName='Helvetica', fontSize=10, leading=14, textColor=text_dark)
    # Strip markdown symbols like ** for pdf compatibility if needed, or format
    raw_rec = data.get('recommendation', '')
    clean_rec = raw_rec.replace('**', '') # Simple formatting
    story.append(Paragraph(clean_rec, rec_style))
    story.append(Spacer(1, 10))
    
    # Security Parameters Checklist
    story.append(Paragraph("Security Parameters & Audits", styles['SectionHeader']))
    ssl_info = data.get('ssl', {})
    whois_info = data.get('whois', {})
    
    ports_str = ", ".join(map(str, data.get('open_ports', []))) if data.get('open_ports') else "None Detected"
    ssl_status = "Secure & Verified" if ssl_info.get('valid') else f"Failed Check ({ssl_info.get('status_text')})"
    
    audit_data = [
        [Paragraph("<b>Audit Item</b>", lbl_style), Paragraph("<b>Status & Summary Details</b>", lbl_style)],
        [Paragraph("HTTPS Support", val_style), Paragraph(data.get('https', 'Disabled'), val_style)],
        [Paragraph("SSL Certificate", val_style), Paragraph(f"Status: {ssl_status}<br/>Issuer: {ssl_info.get('issuer')}<br/>Expires: {ssl_info.get('expiry_date')} ({ssl_info.get('days_remaining')} days remaining)", val_style)],
        [Paragraph("Domain WHOIS", val_style), Paragraph(f"Age: {whois_info.get('domain_age')}<br/>Registrar: {whois_info.get('registrar')}<br/>Organization: {whois_info.get('organization')} ({whois_info.get('country')})<br/>Created: {whois_info.get('creation_date')} | Expires: {whois_info.get('expiry_date')}", val_style)],
        [Paragraph("Open Ports", val_style), Paragraph(ports_str, val_style)]
    ]
    audit_table = Table(audit_data, colWidths=[130, 374])
    audit_table.setStyle(TableStyle([
        ('BOX', (0,0), (-1,-1), 0.5, colors.HexColor("#BDC3C7")),
        ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor("#BDC3C7")),
        ('PADDING', (0,0), (-1,-1), 6),
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#EAEDED")),
        ('VALIGN', (0,0), (-1,-1), 'TOP'),
    ]))
    story.append(audit_table)
    story.append(Spacer(1, 10))

    # Threat Intelligence Integrations
    vt = data.get('virustotal', {})
    sb = data.get('safe_browsing', {})
    if vt.get('available') or sb.get('available'):
        story.append(Paragraph("Threat Intelligence Diagnostics", styles['SectionHeader']))
        intel_rows = [
            [Paragraph("<b>Auditor Source</b>", lbl_style), Paragraph("<b>Diagnostic</b>", lbl_style), Paragraph("<b>Details / Detections</b>", lbl_style)]
        ]
        if vt.get('available'):
            intel_rows.append([
                Paragraph("VirusTotal Cloud", val_style),
                Paragraph("Clean" if vt.get('malicious') == 0 else "Flagged", val_style),
                Paragraph(f"Detections: {vt.get('ratio')} engines matched signature database", val_style)
            ])
        if sb.get('available'):
            intel_rows.append([
                Paragraph("Google Safe Browsing", val_style),
                Paragraph(sb.get('status'), val_style),
                Paragraph("URL matches safe status criteria" if sb.get('status') == 'Clean' else "Identified as hosting phishing/malware content", val_style)
            ])
        intel_table = Table(intel_rows, colWidths=[120, 100, 284])
        intel_table.setStyle(TableStyle([
            ('BOX', (0,0), (-1,-1), 0.5, colors.HexColor("#BDC3C7")),
            ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor("#BDC3C7")),
            ('PADDING', (0,0), (-1,-1), 6),
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#EAEDED")),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ]))
        story.append(intel_table)

    doc.build(story, canvasmaker=NumberedCanvas)
    buffer.seek(0)
    return buffer

# ---------------------------------------------------------
# Flask App Routes
# ---------------------------------------------------------

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/analyze', methods=['POST'])
def analyze():
    # Force JSON format check
    if not request.is_json:
        return jsonify({"error": "Request body must be JSON"}), 400

    req_data = request.get_json()
    url = req_data.get('url', '').strip()

    if not url:
        return jsonify({"error": "URL parameter is missing or empty"}), 400

    hostname, cleaned_url = sanitize_and_parse_url(url)
    if not hostname:
        return jsonify({"error": "Invalid URL or domain format"}), 400

    # Retrieve optional API keys from Headers or Env
    vt_key = request.headers.get('X-VirusTotal-Key') or os.environ.get('VIRUSTOTAL_API_KEY')
    sb_key = request.headers.get('X-SafeBrowsing-Key') or os.environ.get('SAFE_BROWSING_API_KEY')

    # 1. Run reachability and response time diagnostics
    reachability, response_time, latency_ms, https_status = check_reachability_and_latency(hostname)

    # 2. Run SSL validator (only if reachable)
    ssl_details = perform_ssl_check(hostname) if reachability else {
        "valid": False, "status_text": "Host Unreachable", "issuer": "N/A", "expiry_date": "N/A", "days_remaining": 0
    }

    # 3. Run WHOIS registry scraper
    whois_details = perform_whois_lookup(hostname)

    # 4. Resolve IP and ISP Hosting provider
    ip_address, hosting_provider = get_ip_and_hosting(hostname)

    # 5. Fast Port Scanning
    open_ports = check_open_ports(hostname) if reachability else []

    # 6. Check third-party Threat APIs if available
    vt_data = check_virustotal(hostname, vt_key)
    sb_data = check_google_safe_browsing(hostname, sb_key)

    # 7. Trust Score Logic Engine
    score, status, risk_level, reasons, deductions = calculate_trust_score(
        https_status, ssl_details, whois_details, reachability, latency_ms, hostname, vt_data, sb_data
    )

    # 8. Generate AI Recommendation Safety Write-up
    recommendation = generate_ai_recommendation(
        score, status, risk_level, https_status, ssl_details, whois_details, hostname, deductions
    )

    # Compile unified JSON response
    response_payload = {
        "url": cleaned_url,
        "hostname": hostname,
        "score": score,
        "status": status,
        "risk_level": risk_level,
        "https": https_status,
        "ssl": ssl_details,
        "whois": whois_details,
        "ip_address": ip_address,
        "hosting_provider": hosting_provider,
        "open_ports": open_ports,
        "reachability": "Reachable" if reachability else "Unreachable",
        "response_time": response_time,
        "recommendation": recommendation,
        "reasons": reasons,
        "deductions": deductions,
        "virustotal": vt_data,
        "safe_browsing": sb_data
    }

    return jsonify(response_payload)

@app.route('/generate-pdf', methods=['POST'])
def generate_pdf():
    # Generates a PDF dynamic binary directly from client-submitted data
    if not request.is_json:
        return jsonify({"error": "Request body must be JSON"}), 400
        
    data = request.get_json()
    hostname = data.get('hostname', 'domain')
    
    try:
        pdf_buffer = create_pdf_report(data)
        return send_file(
            pdf_buffer,
            as_attachment=True,
            download_name=f"TrustLens_Report_{hostname}.pdf",
            mimetype="application/pdf"
        )
    except Exception as e:
        return jsonify({"error": f"Failed to generate report PDF: {str(e)}"}), 500

if __name__ == '__main__':
    # Run locally on port 5000
    app.run(host='127.0.0.1', port=5000, debug=True)
