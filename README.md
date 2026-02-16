# AZT-NO: Adaptive Zero-Trust Network Observer

AZT-NO is a production-quality cybersecurity prototype designed to demonstrate AI-powered threat detection within a Zero-Trust architectural framework.

## Architecture
The system follows a modular architecture:
- **Data Layer**: Preprocesses network flow data, handles encoding, and normalizes features.
- **AI Layer**: Utilizes a Random Forest classifier for high-accuracy threat detection.
- **Trust Engine**: Implements dynamic trust scoring where entities must earn trust through consistent normal behavior and lose it immediately upon detection of anomalous/threatening activity.
- **API Layer**: FastAPI-based microservice for communication between the AI engine and the frontend.
- **Dashboard**: A sleek, monochrome interface for real-time monitoring and reporting.

## AI Model & Trust Logic
- **Model justification**: Random Forest was selected for its exceptional performance on tabular network data and its resistance to overfitting.
- **Zero-Trust Logic**: No traffic is trusted by default. Every IP starts with a baseline trust score which fluctuates based on real-time classification results.

## Performance Results
- **Accuracy**: High precision and recall across all threat categories.
- **Latency**: Sub-millisecond inference time on standard hardware.

## Getting Started

### Prerequisites
- Python 3.8+
- pip (Python package manager)

### Installation
1. Clone the repository:
   ```bash
   git clone https://github.com/harikrishnanklcs24-creator/AZT_NEW.git
   cd AZT_NEW
   ```
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

### Running the Application
1. **Train the AI Model**:
   Execute the training script to generate the model and necessary assets:
   ```bash
   python train_model.py
   ```
2. **Start the API Server**:
   Run the FastAPI application:
   ```bash
   python app.py
   ```
   The API will be available at `http://localhost:8000`.
3. **View the Dashboard**:
   Open `index.html` in your preferred web browser to see the real-time monitoring dashboard.

## License
Confidential / Prototype.
