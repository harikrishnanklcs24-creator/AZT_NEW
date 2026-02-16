import numpy as np

class TrustEngine:
    def __init__(self, initial_score=50):
        self.scores = {}  # src_ip -> score
        self.initial_score = initial_score
        self.recovery_rate = 0.5
        self.penalties = {
            'Normal': -0.1,  # Slight penalty or just maintenance if not 'Normal'
            'PortScan': 20,
            'BruteForce': 30,
            'DoS': 40,
            'DDoS': 50,
            'Malware': 60,
            'Botnet': 60
        }
    
    def get_score(self, ip):
        return self.scores.get(ip, self.initial_score)
    
    def update_score(self, ip, label):
        current_score = self.get_score(ip)
        
        if label == 'Normal':
            # Recover score over time with normal behavior
            new_score = min(100, current_score + self.recovery_rate)
        else:
            # Apply penalty based on threat type
            penalty = self.penalties.get(label, 10)
            new_score = max(0, current_score - penalty)
            
        self.scores[ip] = new_score
        return new_score

    def get_risk_level(self, score):
        if score > 80: return "Low"
        if score > 50: return "Medium"
        if score > 20: return "High"
        return "Critical"
