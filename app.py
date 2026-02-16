from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import joblib
import pandas as pd
import time
from datetime import datetime
from trust_engine import TrustEngine
from threat_intel import ThreatIntelModule
from typing import List, Dict
import asyncio

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Load assets
model = joblib.load("azt_no_model.pkl")
scaler = joblib.load("scaler.pkl")
encoders = joblib.load("encoders.pkl")
model_metrics = joblib.load("model_metrics.pkl")

trust_engine = TrustEngine()
intel_module = ThreatIntelModule()
history = []
perf_metrics = {
    "model_accuracy": model_metrics['accuracy'],
    "avg_inference_time": model_metrics['inference_time_avg'],
    "total_analyzed": 0,
    "threats_detected": 0,
    "intel_matches": 0
}

@app.on_event("startup")
async def startup_event():
    # Fetch intel on startup and schedule periodic refresh
    asyncio.create_task(periodic_intel_refresh())

async def periodic_intel_refresh():
    while True:
        intel_module.fetch_latest_threats()
        await asyncio.sleep(3600)  # Refresh every hour

@app.get("/api/intel")
async def get_intel():
    return intel_module.get_summary()

@app.get("/api/metrics")
async def get_metrics():
    return perf_metrics

@app.get("/api/dashboard")
async def get_dashboard():
    # Summarize history for dashboard
    df = pd.DataFrame(history)
    if df.empty:
        return {
            "threat_distribution": {},
            "threat_timeline": [],
            "top_risky_ips": []
        }
    
    dist = df['label'].value_counts().to_dict()
    timeline = df.groupby(df['timestamp'].str[:16])['is_threat'].sum().reset_index().to_dict('records')
    
    # Trust scores
    ips = []
    for ip in trust_engine.scores:
        score = trust_engine.scores[ip]
        ips.append({"ip": ip, "score": score, "risk": trust_engine.get_risk_level(score)})
    
    top_risky = sorted(ips, key=lambda x: x['score'])[:10]
    
    return {
        "threat_distribution": dist,
        "threat_timeline": timeline,
        "top_risky_ips": top_risky,
        "recent_detections": history[-10:][::-1]
    }

@app.post("/api/analyze")
async def analyze_batch(batch: List[Dict]):
    global perf_metrics
    start_time = time.time()
    
    results = []
    for item in batch:
        # Preprocess
        raw_data = {
            'protocol': encoders['protocol'].transform([item['protocol']])[0],
            'src_port': item['src_port'],
            'dst_port': item['dst_port'],
            'packet_size': item['packet_size'],
            'packets': item['packets'],
            'bytes': item['bytes'],
            'flow_duration': item['flow_duration']
        }
        
        df_item = pd.DataFrame([raw_data])
        num_cols = ['src_port', 'dst_port', 'packet_size', 'packets', 'bytes', 'flow_duration']
        df_item[num_cols] = scaler.transform(df_item[num_cols])
        
        # Inference
        pred_idx = model.predict(df_item)[0]
        label = encoders['label'].classes_[pred_idx]
        is_threat = label != 'Normal'
        
        # Trust update
        score = trust_engine.update_score(item['src_ip'], label)
        
        # External Intel Check
        intel_match = intel_module.is_malicious(item['src_ip'])
        if intel_match:
            perf_metrics["intel_matches"] += 1
            if not is_threat: # If model didn't catch it but intel did
                label = f"{label} (Intel Hit)"
                is_threat = True
        
        record = {
            "timestamp": datetime.now().isoformat(),
            "src_ip": item['src_ip'],
            "dst_ip": item['dst_ip'],
            "label": label,
            "is_threat": is_threat,
            "intel_match": intel_match,
            "trust_score": score
        }
        history.append(record)
        results.append(record)
        
        perf_metrics["total_analyzed"] += 1
        if is_threat:
            perf_metrics["threats_detected"] += 1
            
    analysis_time = time.time() - start_time
    return {"results": results, "analysis_time": analysis_time}

@app.get("/api/report")
async def generate_report():
    if not history:
        return {"error": "No data available"}
    
    df = pd.DataFrame(history)
    report = {
        "total_traffic": len(df),
        "threats": len(df[df['is_threat']]),
        "threat_types": df[df['is_threat']]['label'].value_counts().to_dict(),
        "avg_trust_score": df['trust_score'].mean(),
        "generation_time": datetime.now().isoformat()
    }
    return report

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
