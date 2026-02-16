const API_URL = "http://localhost:8000/api";

let timelineChart, distChart;

async function fetchData() {
    try {
        const metricsRes = await fetch(`${API_URL}/metrics`);
        const metrics = await metricsRes.json();

        document.getElementById('acc-val').innerText = `${(metrics.model_accuracy * 100).toFixed(2)}%`;
        document.getElementById('total-val').innerText = metrics.total_analyzed;
        document.getElementById('threat-val').innerText = metrics.threats_detected;
        document.getElementById('intel-val').innerText = metrics.intel_matches || 0;
        document.getElementById('time-val').innerText = (metrics.avg_inference_time * 1000).toFixed(4);

        const intelRes = await fetch(`${API_URL}/intel`);
        const intel = await intelRes.json();
        document.getElementById('intel-source').innerHTML = `
            <strong>Source:</strong> ${intel.source}<br>
            <strong>Indicators:</strong> ${intel.indicator_count}<br>
            <strong>Last Updated:</strong> ${intel.last_updated}
        `;

        const dashboardRes = await fetch(`${API_URL}/dashboard`);
        const data = await dashboardRes.json();

        updateCharts(data);
        updateTables(data);
    } catch (e) {
        console.error("Scale error:", e);
    }
}

function updateCharts(data) {
    // Timeline Chart
    const timelineCtx = document.getElementById('timelineChart').getContext('2d');
    const timelineLabels = data.threat_timeline.map(t => t.timestamp);
    const timelineData = data.threat_timeline.map(t => t.is_threat);

    if (timelineChart) timelineChart.destroy();
    timelineChart = new Chart(timelineCtx, {
        type: 'line',
        data: {
            labels: timelineLabels,
            datasets: [{
                label: 'Threats Detected',
                data: timelineData,
                borderColor: '#ffffff',
                backgroundColor: 'rgba(255,255,255,0.1)',
                borderWidth: 2,
                tension: 0.1,
                fill: true
            }]
        },
        options: {
            responsive: true,
            scales: {
                y: { grid: { color: '#333' }, ticks: { color: '#fff' } },
                x: { grid: { color: '#333' }, ticks: { color: '#fff' } }
            },
            plugins: { legend: { labels: { color: '#fff' } } }
        }
    });

    // Distribution Chart
    const distCtx = document.getElementById('distChart').getContext('2d');
    const distLabels = Object.keys(data.threat_distribution);
    const distData = Object.values(data.threat_distribution);

    if (distChart) distChart.destroy();
    distChart = new Chart(distCtx, {
        type: 'bar',
        data: {
            labels: distLabels,
            datasets: [{
                data: distData,
                backgroundColor: ['#ffffff', '#aaaaaa', '#777777', '#444444'],
                borderWidth: 0
            }]
        },
        options: {
            responsive: true,
            scales: {
                y: { grid: { color: '#333' }, ticks: { color: '#fff' } },
                x: { grid: { color: '#333' }, ticks: { color: '#fff' } }
            },
            plugins: { legend: { display: false } }
        }
    });
}

function updateTables(data) {
    const tableBody = document.querySelector('#trust-table tbody');
    tableBody.innerHTML = '';
    data.top_risky_ips.forEach(item => {
        const row = `<tr>
            <td>${item.ip}</td>
            <td>${item.score.toFixed(2)}</td>
            <td><span class="risk-tag">${item.risk}</span></td>
        </tr>`;
        tableBody.innerHTML += row;
    });

    const detectionsDiv = document.getElementById('detections');
    detectionsDiv.innerHTML = '';
    data.recent_detections.forEach(d => {
        const node = document.createElement('div');
        node.className = `threat-row ${d.is_threat ? 'danger' : ''}`;
        node.style.padding = '0.5rem';
        node.style.borderBottom = '1px solid #222';
        node.innerHTML = `<small>${d.timestamp.split('T')[1].split('.')[0]}</small> 
                          <strong>${d.src_ip}</strong> -> ${d.label} ${d.intel_match ? '●' : ''}`;
        detectionsDiv.appendChild(node);
    });
}

document.getElementById('report-btn').onclick = async () => {
    const res = await fetch(`${API_URL}/report`);
    const data = await res.json();
    const body = document.getElementById('report-body');
    body.innerHTML = `
        <pre style="color:white; background:#000; padding:1rem; border:1px solid #333;">
TOTAL TRAFFIC: ${data.total_traffic}
THREATS DETECTED: ${data.threats}
AVG TRUST SCORE: ${data.avg_trust_score.toFixed(2)}

THREAT BREAKDOWN:
${JSON.stringify(data.threat_types, null, 2)}

GENERATED AT: ${data.generation_time}
        </pre>
    `;
    document.getElementById('report-modal').style.display = 'block';
};

// Initial and Periodic Fetch
fetchData();
setInterval(fetchData, 5000);
