import pandas as pd
import numpy as np
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.model_selection import train_test_split
import time
import os

class DataManager:
    def __init__(self, csv_path):
        self.csv_path = csv_path
        self.label_encoders = {}
        self.scaler = StandardScaler()
        self.features = ['protocol', 'src_port', 'dst_port', 'packet_size', 'packets', 'bytes', 'flow_duration']
        self.target = 'label'
        
    def load_and_preprocess(self):
        start_time = time.time()
        print(f"Loading dataset from {self.csv_path}...")
        
        if not os.path.exists(self.csv_path):
            raise FileNotFoundError(f"Dataset not found at {self.csv_path}")
            
        df = pd.read_csv(self.csv_path)
        
        # Handle missing values
        df = df.dropna()
        
        # Basic feature engineering or selection based on dataset
        # Protocol is categorical, ports are numerical but often treated as categorical in some contexts,
        # here we'll encode protocol.
        
        le_proto = LabelEncoder()
        df['protocol'] = le_proto.fit_transform(df['protocol'])
        self.label_encoders['protocol'] = le_proto
        
        # Target encoding
        le_label = LabelEncoder()
        df['label_encoded'] = le_label.fit_transform(df['label'])
        self.label_encoders['label'] = le_label
        
        # Mapping for later use
        self.label_mapping = dict(zip(le_label.classes_, le_label.transform(le_label.classes_)))
        self.reverse_label_mapping = {v: k for k, v in self.label_mapping.items()}
        
        X = df[self.features]
        y = df['label_encoded']
        
        # Normalize numerical features
        numerical_cols = ['src_port', 'dst_port', 'packet_size', 'packets', 'bytes', 'flow_duration']
        X.loc[:, numerical_cols] = self.scaler.fit_transform(X[numerical_cols])
        
        X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
        
        load_time = time.time() - start_time
        print(f"Dataset loaded and preprocessed in {load_time:.4f} seconds.")
        
        return X_train, X_test, y_train, y_test, load_time

if __name__ == "__main__":
    dm = DataManager("AZT_NO_Network_Threat_Dataset.csv")
    X_train, X_test, y_train, y_test, l_time = dm.load_and_preprocess()
    print(f"Train shape: {X_train.shape}, Test shape: {X_test.shape}")
    print(f"Labels: {dm.label_mapping}")
