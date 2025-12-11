import requests
import os
from dotenv import load_dotenv
import json

load_dotenv()
VT_API_KEY = os.environ.get("VT_API_KEY")
VT_BASE_URL = "https://www.virustotal.com/api/v3"

def get_attributes(file_hash):
    url = f"{VT_BASE_URL}/files/{file_hash}"
    headers = {"x-apikey": VT_API_KEY}
    response = requests.get(url, headers=headers)
    if response.status_code == 200:
        data = response.json()
        attr = data['data']['attributes']
        
        # Check AV Results for CVE strings
        results = attr.get('last_analysis_results', {})
        print("Scaning AV Results for CVE...")
        for engine, result in results.items():
            result_name = result.get('result')
            if result_name and "CVE" in result_name.upper():
                print(f"FOUND in {engine}: {result_name}")

        # Check YARA
        print("\nScanning YARA results...")
        yara = attr.get('crowdsourced_yara_results', [])
        for rule in yara:
            print(f"Rule: {rule}")
            
    else:
        print(f"Error: {response.status_code}")

# Log4j 2.0.2 hash
get_attributes("a00a54e3fb8cb83fab38f8714f240ecc13ab9c492584aa571aec5fc71b48732d")
