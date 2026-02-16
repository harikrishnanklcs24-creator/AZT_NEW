import requests
import pandas as pd
import time
from datetime import datetime
import re

class ThreatIntelModule:
    def __init__(self):
        # URLHaus provide a plain text list of IPs of malware distribution sites
        self.feed_url = "https://urlhaus.abuse.ch/downloads/hostfile/"
        self.malicious_ips = set()
        self.last_update = None

    def fetch_latest_threats(self):
        """
        Fetches the latest malicious host list from URLHaus.
        """
        print(f"[{datetime.now()}] Fetching threat intelligence from URLHaus...")
        try:
            response = requests.get(self.feed_url, timeout=15)
            if response.status_code == 200:
                # The format is a hostfile style: 127.0.0.1  domain or IP
                # We want to extract IPs.
                content = response.text
                # Simple regex to find IPs (excluding the 127.0.0.1 loopback)
                ips = re.findall(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', content)
                self.malicious_ips = set([ip for ip in ips if ip != "127.0.0.1"])
                self.last_update = datetime.now().isoformat()
                print(f"Successfully loaded {len(self.malicious_ips)} malicious indicators.")
                return True
        except Exception as e:
            print(f"Error fetching threat feed: {e}")
        return False

    def is_malicious(self, ip):
        return ip in self.malicious_ips

    def get_summary(self):
        return {
            "source": "URLHaus (Abuse.ch)",
            "indicator_count": len(self.malicious_ips),
            "last_updated": self.last_update
        }

if __name__ == "__main__":
    intel = ThreatIntelModule()
    if intel.fetch_latest_threats():
        print(intel.get_summary())
        # Test an IP if needed
        # print(f"Is 8.8.8.8 malicious? {intel.is_malicious('8.8.8.8')}")
