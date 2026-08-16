from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
import re
import requests
import whois
import dns.resolver
from urllib.parse import urlparse
import time
import json
from datetime import datetime
import hashlib
import os
from bs4 import BeautifulSoup
import tldextract
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import threading

app = Flask(__name__)
CORS(app)

# In-memory storage for demo
email_db = []
analysis_history = []

class PhishAnalyzer:
    def __init__(self):
        self.safe_domains = [
            'onlinesbi.sbi', 'sbi.co.in', 'amazon.in', 'netflix.com', 
            'company.com', 'google.com', 'microsoft.com', 'github.com'
        ]
        self.suspicious_keywords = [
            'urgent', 'immediately', 'verify', 'secure', 'login', 'password',
            'suspend', 'restrict', 'action required', 'confirm now', 'payment'
        ]
    
    def analyze_email_tone(self, subject, body, sender):
        """Analyze email tone and content"""
        tone_score = 0
        reasons = []
        
        # Check for urgency
        urgency_patterns = ['urgent', 'immediately', 'asap', 'right away', 'required immediately']
        urgency_count = sum(1 for word in urgency_patterns if word in subject.lower() or word in body.lower())
        
        if urgency_count > 0:
            tone_score += 30
            reasons.append(f"Email contains {urgency_count} urgency indicators")
        
        # Check for authority pressure
        authority_senders = ['cfo', 'hr', 'ceo', 'director', 'manager', 'finance', 'bank']
        if any(auth in sender.lower() for auth in authority_senders):
            tone_score += 20
            reasons.append("Email appears to be from authority figure")
        
        # Check for grammatical errors (simple check)
        if len(re.findall(r'[A-Z]', subject)) > len(subject) * 0.5:
            tone_score += 10
            reasons.append("Excessive capitalization in subject")
        
        return tone_score, reasons
    
    def analyze_url(self, url):
        """Analyze URL for phishing indicators"""
        url_score = 0
        reasons = []
        
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            
            # Check for typosquatting
            for safe_domain in self.safe_domains:
                if self.is_typosquatting(domain, safe_domain):
                    url_score += 40
                    reasons.append(f"Possible typosquatting of {safe_domain}")
                    break
            
            # Check for IP address instead of domain
            ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
            if re.match(ip_pattern, domain):
                url_score += 30
                reasons.append("URL uses IP address instead of domain name")
            
            # Check for suspicious characters
            if '-' in domain and domain.count('-') > 2:
                url_score += 15
                reasons.append("Multiple hyphens in domain (suspicious)")
            
            # Check domain age (if we can get whois info)
            try:
                domain_info = whois.whois(domain)
                if domain_info.creation_date:
                    if isinstance(domain_info.creation_date, list):
                        creation_date = domain_info.creation_date[0]
                    else:
                        creation_date = domain_info.creation_date
                    
                    domain_age = (datetime.now() - creation_date).days
                    if domain_age < 30:
                        url_score += 25
                        reasons.append(f"Domain is very new ({domain_age} days old)")
            except:
                pass
            
            # Check HTTPS
            if parsed.scheme != 'https':
                url_score += 20
                reasons.append("Connection is not HTTPS")
            
            # Check for suspicious subdomains
            if domain.count('.') > 2:
                url_score += 10
                reasons.append("Multiple subdomains detected")
                
        except Exception as e:
            reasons.append(f"URL parsing error: {str(e)}")
        
        return url_score, reasons
    
    def is_typosquatting(self, test_domain, original_domain):
        """Check if domain is typosquatting"""
        # Simple Levenshtein-like check for demo
        def similarity(s1, s2):
            if len(s1) < len(s2):
                return similarity(s2, s1)
            if len(s2) == 0:
                return len(s1)
            
            previous_row = range(len(s2) + 1)
            for i, c1 in enumerate(s1):
                current_row = [i + 1]
                for j, c2 in enumerate(s2):
                    insertions = previous_row[j + 1] + 1
                    deletions = current_row[j] + 1
                    substitutions = previous_row[j] + (c1 != c2)
                    current_row.append(min(insertions, deletions, substitutions))
                previous_row = current_row
            
            return previous_row[-1]
        
        dist = similarity(test_domain, original_domain)
        return dist <= 2 and test_domain != original_domain
    
    def analyze_sender_reputation(self, sender_email, sender_name):
        """Analyze sender reputation"""
        reputation_score = 0
        reasons = []
        
        # Extract email from sender string
        email_match = re.search(r'<(.+?)>', sender_name)
        actual_email = email_match.group(1) if email_match else sender_email
        
        if actual_email:
            domain = actual_email.split('@')[1] if '@' in actual_email else ''
            
            # Check if sender email matches name
            if sender_name and any(auth in sender_name.lower() for auth in ['cfo', 'hr', 'ceo']) and \
               'company.com' not in domain:
                reputation_score += 25
                reasons.append("Sender name/email domain mismatch detected")
        
            # Check for free email providers in business context
            free_domains = ['gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com']
            if any(free_domain in domain for free_domain in free_domains) and \
               any(auth in sender_name.lower() for auth in ['cfo', 'hr', 'ceo', 'bank']):
                reputation_score += 20
                reasons.append("Business communication from free email provider")
        
        return reputation_score, reasons
    
    def sandbox_url_check(self, url):
        """Simulate sandbox analysis"""
        sandbox_score = 0
        reasons = []
        
        try:
            # Simulate checking for known malicious patterns
            response = requests.get(url, timeout=10, verify=False)
            
            # Check for login forms
            soup = BeautifulSoup(response.text, 'html.parser')
            login_forms = soup.find_all('form')
            password_fields = soup.find_all('input', {'type': 'password'})
            
            if password_fields and not any(domain in url for domain in self.safe_domains):
                sandbox_score += 35
                reasons.append("Page contains password field (potential credential harvesting)")
            
            # Check page title for impersonation
            title = soup.find('title')
            if title:
                title_text = title.get_text().lower()
                if any(bank in title_text for bank in ['sbi', 'bank', 'login', 'sign in']) and \
                   not any(safe in url for safe in self.safe_domains):
                    sandbox_score += 25
                    reasons.append("Page title suggests financial institution impersonation")
                    
        except Exception as e:
            reasons.append(f"Sandbox analysis failed: {str(e)}")
        
        return sandbox_score, reasons
    
    def analyze_qr_code(self, qr_data):
        """Analyze QR code content"""
        qr_score = 0
        reasons = []
        
        # Check if QR data contains URL
        if qr_data.startswith('http'):
            url_score, url_reasons = self.analyze_url(qr_data)
            qr_score += url_score
            reasons.extend(url_reasons)
            reasons.append("QR code contains clickable URL")
        else:
            # Analyze other QR content types
            if len(qr_data) > 100:
                qr_score += 15
                reasons.append("QR contains unusually long data")
            
            # Check for base64 encoded content
            if re.match(r'^[A-Za-z0-9+/]*={0,2}$', qr_data) and len(qr_data) > 50:
                qr_score += 10
                reasons.append("QR contains base64 encoded data")
        
        return qr_score, reasons
    
    def extract_urls_from_text(self, text):
        """Extract URLs from email text"""
        url_pattern = r'https?://[^\s<>"]+|www\.[^\s<>"]+'
        urls = re.findall(url_pattern, text)
        return urls
    
    def extract_qr_data_from_text(self, text):
        """Extract QR code data from email text (simplified)"""
        # In a real implementation, this would parse actual QR code images
        # For demo, we'll look for QR code mentions and embedded data
        qr_data = []
        if 'qr' in text.lower() or 'qrcode' in text.lower():
            # Extract URLs that might be QR code targets
            urls = self.extract_urls_from_text(text)
            qr_data.extend(urls)
        return qr_data
    
    def comprehensive_analysis(self, email_data):
        """Perform comprehensive phishing analysis"""
        total_score = 0
        all_reasons = []
        
        # Extract URLs and QR codes from email body
        urls = self.extract_urls_from_text(email_data['body'])
        qr_codes = self.extract_qr_data_from_text(email_data['body'])
        
        # Analyze tone and content
        tone_score, tone_reasons = self.analyze_email_tone(
            email_data['subject'], 
            email_data['body'], 
            email_data['sender']
        )
        total_score += tone_score
        all_reasons.extend(tone_reasons)
        
        # Analyze sender
        sender_score, sender_reasons = self.analyze_sender_reputation(
            email_data.get('sender_email', ''),
            email_data['sender']
        )
        total_score += sender_score
        all_reasons.extend(sender_reasons)
        
        # Analyze URLs
        url_scores = []
        for url in urls:
            url_score, url_reasons = self.analyze_url(url)
            url_scores.append(url_score)
            all_reasons.extend(url_reasons)
        
        if url_scores:
            total_score += max(url_scores)
        
        # Analyze QR codes
        qr_scores = []
        for qr in qr_codes:
            qr_score, qr_reasons = self.analyze_qr_code(qr)
            qr_scores.append(qr_score)
            all_reasons.extend(qr_reasons)
        
        if qr_scores:
            total_score += max(qr_scores)
        
        # Sandbox analysis for URLs
        for url in urls:
            sandbox_score, sandbox_reasons = self.sandbox_url_check(url)
            total_score += sandbox_score
            all_reasons.extend(sandbox_reasons)
        
        # Cap score at 100
        total_score = min(total_score, 100)
        
        # Determine threat level
        if total_score >= 70:
            threat_level = "HIGH"
            status = "unsafe"
        elif total_score >= 40:
            threat_level = "MEDIUM"
            status = "suspicious"
        else:
            threat_level = "LOW"
            status = "safe"
        
        return {
            'threat_level': threat_level,
            'status': status,
            'score': total_score,
            'reasons': list(set(all_reasons)),  # Remove duplicates
            'analysis_time': datetime.now().isoformat(),
            'urls_found': urls,
            'qr_codes_found': qr_codes
        }

analyzer = PhishAnalyzer()

# Routes to serve the UI
@app.route('/')
def index():
    return """
    <!DOCTYPE html>
    <html>
    <head>
        <title>PhishMirror - Advanced Email Security</title>
        <meta http-equiv="refresh" content="0; url='/static/index.html'">
    </head>
    <body>
        <p>Redirecting to PhishMirror...</p>
    </body>
    </html>
    """

@app.route('/api/emails', methods=['GET'])
def get_emails():
    """Get all emails"""
    return jsonify({
        'emails': email_db,
        'count': len(email_db)
    })

@app.route('/api/emails', methods=['POST'])
def add_email():
    """Add a new email"""
    email_data = request.json
    email_data['id'] = len(email_db) + 1
    email_data['received_at'] = datetime.now().isoformat()
    email_data['unread'] = email_data.get('unread', True)
    email_db.append(email_data)
    return jsonify({"status": "success", "id": email_data['id']})

@app.route('/api/analyze/email/<int:email_id>', methods=['GET', 'POST'])
def analyze_email(email_id):
    """Analyze specific email"""
    email = next((e for e in email_db if e['id'] == email_id), None)
    if not email:
        return jsonify({"error": "Email not found"}), 404
    
    analysis = analyzer.comprehensive_analysis(email)
    
    # Store analysis history
    analysis_record = {
        'email_id': email_id,
        'analysis': analysis,
        'analyzed_at': datetime.now().isoformat()
    }
    analysis_history.append(analysis_record)
    
    # Mark email as read
    email['unread'] = False
    
    return jsonify(analysis)

@app.route('/api/analyze/url', methods=['POST'])
def analyze_url_direct():
    """Analyze URL directly"""
    data = request.json
    url = data.get('url')
    
    if not url:
        return jsonify({"error": "URL required"}), 400
    
    url_score, reasons = analyzer.analyze_url(url)
    sandbox_score, sandbox_reasons = analyzer.sandbox_url_check(url)
    
    total_score = url_score + sandbox_score
    all_reasons = reasons + sandbox_reasons
    
    if total_score >= 50:
        status = "unsafe"
    elif total_score >= 25:
        status = "suspicious"
    else:
        status = "safe"
    
    return jsonify({
        'url': url,
        'status': status,
        'score': total_score,
        'reasons': all_reasons,
        'analysis_type': 'url'
    })

@app.route('/api/analyze/qr', methods=['POST'])
def analyze_qr():
    """Analyze QR code data"""
    data = request.json
    qr_data = data.get('qr_data')
    
    if not qr_data:
        return jsonify({"error": "QR data required"}), 400
    
    qr_score, reasons = analyzer.analyze_qr_code(qr_data)
    
    if qr_score >= 30:
        status = "unsafe"
    elif qr_score >= 15:
        status = "suspicious"
    else:
        status = "safe"
    
    return jsonify({
        'qr_data': qr_data,
        'status': status,
        'score': qr_score,
        'reasons': reasons,
        'analysis_type': 'qr'
    })

@app.route('/api/history', methods=['GET'])
def get_analysis_history():
    """Get analysis history"""
    return jsonify({
        'history': analysis_history,
        'total_analyses': len(analysis_history)
    })

@app.route('/api/stats', methods=['GET'])
def get_stats():
    """Get system statistics"""
    safe_count = len([h for h in analysis_history if h['analysis']['status'] == 'safe'])
    suspicious_count = len([h for h in analysis_history if h['analysis']['status'] == 'suspicious'])
    unsafe_count = len([h for h in analysis_history if h['analysis']['status'] == 'unsafe'])
    
    return jsonify({
        'total_emails': len(email_db),
        'total_analyses': len(analysis_history),
        'safe_analyses': safe_count,
        'suspicious_analyses': suspicious_count,
        'unsafe_analyses': unsafe_count,
        'system_status': 'operational'
    })

@app.route('/api/actions/block', methods=['POST'])
def block_content():
    """Block malicious content"""
    data = request.json
    content_type = data.get('type')  # 'url' or 'email'
    content_id = data.get('id')
    
    # In a real implementation, this would update security policies
    return jsonify({
        'status': 'success',
        'message': f'{content_type} blocked successfully',
        'action': 'blocked',
        'timestamp': datetime.now().isoformat()
    })

@app.route('/api/actions/allow', methods=['POST'])
def allow_content():
    """Allow safe content"""
    data = request.json
    content_type = data.get('type')  # 'url' or 'email'
    content_id = data.get('id')
    
    # In a real implementation, this would update security policies
    return jsonify({
        'status': 'success',
        'message': f'{content_type} allowed for all employees',
        'action': 'allowed',
        'timestamp': datetime.now().isoformat()
    })

# Initialize with sample data
def initialize_sample_data():
    """Initialize with sample emails for demo"""
    sample_emails = [
        {
            'id': 1,
            'sender': 'CFO <cfo@company.com>',
            'subject': 'Urgent Payment Approval Required',
            'body': 'Dear Team,\n\nPlease approve the pending vendor payment of ₹4,50,000 immediately to avoid delays.\n\nReference: INV-2025-0045\n\nhttp://payrol1-company.com/secure\n\nRegards,\nFinance Office',
            'received_at': datetime.now().isoformat(),
            'unread': True
        },
        {
            'id': 2,
            'sender': 'HR Department <hr@company.com>',
            'subject': 'Aadhaar Verification Needed',
            'body': 'Dear Employee,\n\nAs part of our KYC update, please complete Aadhaar verification by EOD.\n\nhttp://aadhaar-verify-secure.net/update\n\nRegards,\nHR Team',
            'received_at': datetime.now().isoformat(),
            'unread': True
        },
        {
            'id': 3,
            'sender': 'SBI Alerts <alerts@sbi.com>',
            'subject': 'Security Update Required',
            'body': 'Dear Customer,\n\nPlease update your security information:\n\nhttps://www.onlinesbi.sbi/secure\n\nSincerely,\nSBI Security Team',
            'received_at': datetime.now().isoformat(),
            'unread': False
        },
        {
            'id': 4,
            'sender': 'Bank Alert <alerts@bank-secure.com>',
            'subject': 'Quick Access via QR',
            'body': 'Dear Customer,\n\nFor your convenience, scan the QR below:\n\nQR Code: https://www.onlinesbi.sbi/\n\nRegards,\nBank Team',
            'received_at': datetime.now().isoformat(),
            'unread': False
        }
    ]
    
    # Clear existing data and add samples
    email_db.clear()
    email_db.extend(sample_emails)
    
    # Pre-analyze some emails for demo
    for email in sample_emails[:2]:  # Analyze first two emails
        analysis = analyzer.comprehensive_analysis(email)
        analysis_record = {
            'email_id': email['id'],
            'analysis': analysis,
            'analyzed_at': datetime.now().isoformat()
        }
        analysis_history.append(analysis_record)

if __name__ == '__main__':
    # Initialize sample data
    initialize_sample_data()
    
    # Create static directory for UI files
    os.makedirs('static', exist_ok=True)
    
    print("PhishMirror Backend Server Starting...")
    print("Available Endpoints:")
    print("  GET  /api/emails - Get all emails")
    print("  POST /api/emails - Add new email")
    print("  GET  /api/analyze/email/<id> - Analyze specific email")
    print("  POST /api/analyze/url - Analyze URL")
    print("  POST /api/analyze/qr - Analyze QR code")
    print("  GET  /api/history - Get analysis history")
    print("  GET  /api/stats - Get system statistics")
    
    app.run(host='0.0.0.0', port=5000, debug=True)