import pandas as pd
import requests
import time
import json

def run_simulation():
    df = pd.read_csv("AZT_NO_Network_Threat_Dataset.csv")
    
    print("Starting system simulation...")
    
    # Send packets in small batches to simulate traffic
    batch_size = 5
    for i in range(0, 100, batch_size):
        slice_df = df.iloc[i:i+batch_size]
        batch = slice_df.to_dict('records')
        
        try:
            response = requests.post("http://localhost:8000/api/analyze", json=batch)
            if response.status_code == 200:
                print(f"Sent batch {i//batch_size + 1}, analysis time: {response.json()['analysis_time']:.4f}s")
            else:
                print(f"Error: {response.status_code}")
        except Exception as e:
            print(f"Connection failed: {e}")
            break
            
        time.sleep(1)

if __name__ == "__main__":
    run_simulation()
