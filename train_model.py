import time
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, classification_report
from data_manager import DataManager

def train():
    dm = DataManager("AZT_NO_Network_Threat_Dataset.csv")
    X_train, X_test, y_train, y_test, load_time = dm.load_and_preprocess()
    
    print("Training Random Forest model...")
    start_train = time.time()
    model = RandomForestClassifier(n_estimators=100, random_state=42)
    model.fit(X_train, y_train)
    train_time = time.time() - start_train
    
    print("Evaluating model...")
    start_eval = time.time()
    y_pred = model.predict(X_test)
    eval_time = time.time() - start_eval
    
    accuracy = accuracy_score(y_test, y_pred)
    precision = precision_score(y_test, y_pred, average='weighted')
    recall = recall_score(y_test, y_pred, average='weighted')
    f1 = f1_score(y_test, y_pred, average='weighted')
    
    metrics = {
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "load_time": load_time,
        "train_time": train_time,
        "inference_time_avg": eval_time / len(X_test)
    }
    
    print(f"\nModel Performance Metrics:")
    for k, v in metrics.items():
        print(f"{k}: {v:.4f}")
        
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=dm.label_encoders['label'].classes_))
    
    # Save model and metadata
    joblib.dump(model, "azt_no_model.pkl")
    joblib.dump(dm.scaler, "scaler.pkl")
    joblib.dump(dm.label_encoders, "encoders.pkl")
    joblib.dump(metrics, "model_metrics.pkl")
    
    print("Model and assets saved successfully.")

if __name__ == "__main__":
    train()
