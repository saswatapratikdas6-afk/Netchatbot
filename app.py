import nmap
import requests
import socket
import re
from flask import Flask, render_template, request, jsonify
from urllib.parse import urlparse

app = Flask(__name__)

# Initialize Nmap
nm = nmap.PortScanner()

def get_geolocation(ip):
    try:
        # 5 second timeout to prevent hanging
        response = requests.get(f'http://ip-api.com/json/{ip}', timeout=5)
        return response.json()
    except:
        return {}

def parse_command(user_input):
    parts = user_input.split()
    target = None
    flags = []
    
    skip_next = False
    for i, part in enumerate(parts):
        if skip_next:
            skip_next = False
            continue
        if part.startswith('-'):
            flags.append(part)
            if part == '-p' and i + 1 < len(parts):
                flags.append(parts[i+1])
                skip_next = True
        else:
            if not target: target = part

    if target:
        if target.startswith("http"):
            try: target = urlparse(target).netloc
            except: pass
    return target, flags

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/chat', methods=['POST'])
def chat():
    command = request.json.get('message', '').strip()
    
    if not command:
        return jsonify({"response": "System: Input required."})

    # 1. Parse Command
    target_domain, flags = parse_command(command)
    
    if not target_domain:
        return jsonify({"response": "Error: No target specified."})

    # 2. Resolve IP
    try:
        target_ip = socket.gethostbyname(target_domain)
    except:
        return jsonify({"response": f"Error: Could not resolve '{target_domain}'."})

    # 3. GEO-CHECK (Non-Blocking)
    geo_data = get_geolocation(target_ip)
    country = geo_data.get('country', 'Unknown')
    country_code = geo_data.get('countryCode', 'XX')
    
    # Logic: If it's NOT India, we just mark it, but we DO NOT STOP.
    status_label = "ACTIVE"
    if country_code != 'IN':
        status_label = f"FOREIGN ({country_code})"

    # 4. Construct Nmap Args
    scan_args = []
    if '-O' in flags: scan_args.append("-O --osscan-guess")
    if '-f' in flags: scan_args.append("-f")
    if '-sS' in flags: scan_args.append("-sS")
    
    # Port handling
    port_arg = "-F" # Default Fast Scan
    if '-p' in flags:
        try:
            p_index = flags.index('-p')
            ports = flags[p_index+1]
            port_arg = f"-p {ports}"
        except:
            pass
    scan_args.append(port_arg)
    final_args = " ".join(scan_args)

    try:
        # 5. Execute Scan
        nm.scan(target_ip, arguments=final_args)
        
        if target_ip not in nm.all_hosts():
             return jsonify({"response": f"Host {target_domain} ({target_ip}) is down or blocking pings."})

        scan_result = nm[target_ip]
        
        # Extract Open Ports
        open_ports = []
        if 'tcp' in scan_result:
            for port in scan_result['tcp']:
                state = scan_result['tcp'][port]['state']
                name = scan_result['tcp'][port]['name']
                open_ports.append(f"{port}/{name}")

        # Extract OS (Best Guess)
        os_guess = "Unknown"
        if 'osmatch' in scan_result and scan_result['osmatch']:
            os_guess = scan_result['osmatch'][0]['name']

        response_data = {
            "type": "scan_result",
            "ip": target_ip,
            "target_domain": target_domain,
            "org": geo_data.get('isp', 'Unknown ISP'),
            "country": country,
            "city": geo_data.get('city', 'Unknown'),
            "lat": geo_data.get('lat', 0),
            "lon": geo_data.get('lon', 0),
            "os": os_guess if '-O' in flags else "Standard Scan (No OS)", 
            "status": status_label,
            "ports": open_ports if open_ports else ["None / Filtered"],
            "args_used": final_args
        }
        
        return jsonify({"response": response_data})

    except Exception as e:
        return jsonify({"response": f"Execution Error: {str(e)}"})

if __name__ == '__main__':
    app.run(debug=True, port=5000)