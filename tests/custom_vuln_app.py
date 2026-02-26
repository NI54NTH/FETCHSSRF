from flask import Flask, request, jsonify, make_response
import logging

app = Flask(__name__)
# Configure logging
logging.basicConfig(level=logging.INFO)

@app.route('/')
def home():
    return """
    <h1>Vulnerable App</h1>
    <p>Endpoints:</p>
    <ul>
        <li>GET <a href="/api/fetch?url=http://example.com">/api/fetch?url=...</a> (Classic SSRF)</li>
        <li>GET /api/proxy-image?url=... (Filter Bypass)</li>
        <li>POST /api/check-status (JSON Body Blind SSRF)</li>
        <li>POST /api/webhook-test (JSON Body IP Callback)</li>
    </ul>
    <form action="/submit" method="POST">
        <input type="text" name="url" value="http://target.com">
        <input type="submit" value="Submit">
    </form>
    """

@app.route('/api/fetch', methods=['GET'])
def fetch():
    url = request.args.get('url')
    if not url:
        return "Missing url param", 400
    
    # Cloud Metadata Simulation
    if "169.254.169.254" in url or "metadata.google.internal" in url:
        return "ami-id\ninstance-id\npublic-hostname\niam/", 200

    import requests
    try:
        if url.startswith("http"):
            resp = requests.get(url, timeout=2)
            return resp.text
        elif url.startswith("file://"):
            with open(url.replace("file://", ""), 'r') as f:
                return f.read()
    except Exception as e:
        return str(e), 500

@app.route('/api/proxy-image', methods=['GET'])
def proxy_image():
    """Vulnerable to bypasses"""
    url = request.args.get('url')
    # Weak filter 
    if "127.0.0.1" in url or "localhost" in url:
        return "Blocked", 403
    
    import requests
    try:
        resp = requests.get(url, timeout=2)
        return resp.text
    except:
        return "Error fetching image", 500

@app.route('/api/check-status', methods=['POST'])
def check_status_ssrf():
    """Vulnerable to Blind SSRF via JSON POST"""
    try:
        data = request.get_json(force=True, silent=True)
        if not data or 'url' not in data:
             return jsonify({"error": "Missing 'url' in JSON body"}), 400
        
        target = data['url']
        # Simulated vulnerability
        import requests
        try:
            requests.get(target, timeout=2)
            return jsonify({"status": "alive", "target": target})
        except:
             return jsonify({"status": "down"}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/webhook-test', methods=['POST'])
def webhook_test_ssrf():
    """Vulnerable to Blind SSRF via JSON POST (different param)"""
    try:
        data = request.get_json(force=True, silent=True)
        if not data or 'webhook' not in data:
             return jsonify({"error": "Missing 'webhook' in JSON body"}), 400
        
        target = data['webhook']
        # Simulated vulnerability
        import requests
        try:
            requests.get(target, timeout=2)
            return jsonify({"status": "triggered"})
        except:
             return jsonify({"status": "failed"}), 200
    except Exception as e:
         return jsonify({"error": str(e)}), 500

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5001)
