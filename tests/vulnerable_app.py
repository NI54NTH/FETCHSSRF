from flask import Flask, request, Response
import requests

app = Flask(__name__)

@app.route('/')
def home():
    return """
    <h1>Vulnerable SSRF Lab</h1>
    <ul>
        <li><b>Full Read (GET):</b> /fetch?url=...</li>
        <li><b>Error-Based (GET):</b> /proxy?url=...</li>
        <li><b>Blind/Time-Based (POST):</b> /webhook (JSON: {"callback": "..."})</li>
        <li><b>Header Injection (POST):</b> /api/status (Header: X-Forwarded-For)</li>
        <li><b>Form-Based SSRF (GET/POST):</b> <a href="/check-site">/check-site</a> (HTML Form with Text Input)</li>
    </ul>
    """

@app.route('/fetch')
def fetch_url():
    target = request.args.get('url')
    if not target:
        return "Missing ?url= parameter", 400
    
    try:
        # VULNERABILITY: No input validation!
        # This allows the user to make the server fetch ANY URL.
        # Full Read: Returns content + status
        resp = requests.get(target, timeout=5)
        return Response(resp.content, status=resp.status_code, content_type=resp.headers.get('Content-Type'))
    except Exception as e:
        return f"Error fetching URL: {str(e)}", 500

@app.route('/proxy')
def proxy_url():
    target = request.args.get('url')
    if not target:
        return "Missing ?url= parameter", 400
    try:
        # Error-Based: Returns 200 if success (but NO content), 500 if fail
        requests.get(target, timeout=5)
        return "Proxy Request Sent Successfully", 200
    except Exception:
        # Verbose error is hidden, but status code reveals failure
        return "Proxy Error", 500

@app.route('/webhook', methods=['POST'])
def webhook():
    data = request.get_json(silent=True) or {}
    target = data.get('callback')
    if target:
        try:
            # Blind / Time-Based: Always returns 200, but sync request delays response
            requests.get(target, timeout=5)
        except:
            pass
    return "Webhook Received", 200

@app.route('/api/status', methods=['POST'])
def api_status():
    # Header Injection
    target = request.headers.get('X-Forwarded-For')
    if target:
        try:
            requests.get(target, timeout=5)
        except:
            pass
    return "Status OK", 200

@app.route('/check-site', methods=['GET', 'POST'])
def check_site():
    """HTML form with text input vulnerable to SSRF"""
    if request.method == 'GET':
        return """
        <!DOCTYPE html>
        <html>
        <head><title>Website Checker</title></head>
        <body>
            <h1>Website Status Checker</h1>
            <p>Enter a website URL to check if it's online:</p>
            <form method="POST">
                <label>Website URL:</label><br>
                <input type="text" name="website" placeholder="https://example.com" required style="width:300px; padding:5px;"><br><br>
                <button type="submit">Check Status</button>
            </form>
            <p><a href="/">← Back to Lab Home</a></p>
        </body>
        </html>
        """
    else:  # POST
        website = request.form.get('website')
        if not website:
            return "Missing website parameter", 400
        try:
            # VULNERABILITY: No input validation on user-supplied URL!
            resp = requests.get(website, timeout=5)
            return f"""
            <h1>✓ Website is Online!</h1>
            <p><strong>URL:</strong> {website}</p>
            <p><strong>Status Code:</strong> {resp.status_code}</p>
            <p><strong>Content Length:</strong> {len(resp.content)} bytes</p>
            <h3>Response Preview:</h3>
            <pre>{resp.text[:500]}</pre>
            <p><a href="/check-site">← Check Another Site</a></p>
            """
        except Exception as e:
            return f"<h1>✗ Error</h1><p>{str(e)}</p><p><a href='/check-site'>← Try Again</a></p>", 500

@app.route('/admin')
def admin_panel():
    # Only accessible from localhost (127.0.0.1)
    if request.remote_addr != '127.0.0.1':
        return "Access Denied: Admin panel is local only.", 403
    return "<h1>Welcome Admin!</h1><p>Here is the secret flag: FLAG{SSRF_MASTER}</p>"

if __name__ == '__main__':
    # Run heavily vulnerable
    app.run(host='0.0.0.0', port=5000)
