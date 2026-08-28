// ============================================
// HONEYGUARD - CHART MANAGEMENT
// ============================================

// Store chart instances so old charts can be
// destroyed before new data is rendered.
let attackTimelineChart = null;
let protocolChart = null;
let attackTypeChart = null;
let riskDistributionChart = null;


// ============================================
// SHARED CHART OPTIONS
// ============================================

const commonChartOptions = {
    responsive: true,
    maintainAspectRatio: false,

    plugins: {
        legend: {
            labels: {
                color: "#a8b3cf",
                font: {
                    size: 12
                }
            }
        }
    },

    scales: {
        x: {
            ticks: {
                color: "#8d99b3"
            },

            grid: {
                color: "rgba(255, 255, 255, 0.05)"
            }
        },

        y: {
            beginAtZero: true,

            ticks: {
                color: "#8d99b3",
                precision: 0
            },

            grid: {
                color: "rgba(255, 255, 255, 0.05)"
            }
        }
    }
};


// ============================================
// HELPER: CHECK CHART.JS
// ============================================

function ensureChartJS() {
    if (typeof Chart === "undefined") {
        console.error(
            "Chart.js is not loaded. Check the script order in index.html."
        );

        return false;
    }

    return true;
}


// ============================================
// HELPER: DESTROY EXISTING CHART
// ============================================

function destroyChart(chart) {
    if (chart) {
        chart.destroy();
    }
}


// ============================================
// ATTACK TIMELINE
// Endpoint:
// /dashboard/attack-timeline
// ============================================

function createAttackTimelineChart(data) {
    if (!ensureChartJS()) {
        return;
    }

    const canvas = document.getElementById(
        "attack-timeline-chart"
    );

    if (!canvas) {
        console.error(
            "Attack timeline canvas not found"
        );

        return;
    }

    destroyChart(attackTimelineChart);

    const labels = data.map(
        item => item.date
    );

    const values = data.map(
        item => Number(item.count) || 0
    );

    attackTimelineChart = new Chart(
        canvas,
        {
            type: "line",

            data: {
                labels: labels,

                datasets: [
                    {
                        label: "Attacks",

                        data: values,

                        borderColor: "#00e5ff",

                        backgroundColor:
                            "rgba(0, 229, 255, 0.12)",

                        borderWidth: 2,

                        fill: true,

                        tension: 0.35,

                        pointRadius: 4,

                        pointHoverRadius: 6,

                        pointBackgroundColor:
                            "#00e5ff"
                    }
                ]
            },

            options: {
                ...commonChartOptions,

                interaction: {
                    intersect: false,
                    mode: "index"
                },

                plugins: {
                    ...commonChartOptions.plugins,

                    legend: {
                        display: false
                    }
                }
            }
        }
    );
}


// ============================================
// PROTOCOL DISTRIBUTION
// Endpoint:
// /dashboard/protocols
// ============================================

function createProtocolChart(data) {
    if (!ensureChartJS()) {
        return;
    }

    const canvas = document.getElementById(
        "protocol-chart"
    );

    if (!canvas) {
        console.error(
            "Protocol chart canvas not found"
        );

        return;
    }

    destroyChart(protocolChart);

    const labels = data.map(
        item => item.protocol
    );

    const values = data.map(
        item => Number(item.count) || 0
    );

    protocolChart = new Chart(
        canvas,
        {
            type: "doughnut",

            data: {
                labels: labels,

                datasets: [
                    {
                        data: values,

                        backgroundColor: [
                            "#00e5ff",
                            "#7c4dff",
                            "#00e676",
                            "#ffca28",
                            "#ff5252",
                            "#ff4081"
                        ],

                        borderColor:
                            "#111827",

                        borderWidth: 3,

                        hoverOffset: 8
                    }
                ]
            },

            options: {
                responsive: true,

                maintainAspectRatio: false,

                cutout: "68%",

                plugins: {
                    legend: {
                        position: "bottom",

                        labels: {
                            color: "#a8b3cf",

                            padding: 16,

                            usePointStyle: true,

                            pointStyle: "circle"
                        }
                    }
                }
            }
        }
    );
}


// ============================================
// ATTACK TYPE DISTRIBUTION
// Endpoint:
// /dashboard/attack-types
// ============================================

function createAttackTypeChart(data) {
    if (!ensureChartJS()) {
        return;
    }

    const canvas = document.getElementById(
        "attack-type-chart"
    );

    if (!canvas) {
        console.error(
            "Attack type chart canvas not found"
        );

        return;
    }

    destroyChart(attackTypeChart);

    const labels = data.map(
        item => {
            return String(
                item.attack_type || "unknown"
            )
                .replace(/_/g, " ")
                .replace(
                    /\b\w/g,
                    character => character.toUpperCase()
                );
        }
    );

    const values = data.map(
        item => Number(item.count) || 0
    );

    attackTypeChart = new Chart(
        canvas,
        {
            type: "bar",

            data: {
                labels: labels,

                datasets: [
                    {
                        label: "Detected Attacks",

                        data: values,

                        backgroundColor:
                            "rgba(124, 77, 255, 0.75)",

                        borderColor:
                            "#7c4dff",

                        borderWidth: 1,

                        borderRadius: 6,

                        maxBarThickness: 45
                    }
                ]
            },

            options: {
                ...commonChartOptions,

                plugins: {
                    ...commonChartOptions.plugins,

                    legend: {
                        display: false
                    }
                }
            }
        }
    );
}


// ============================================
// RISK DISTRIBUTION
// Endpoint:
// /dashboard/risk-distribution
// ============================================

function createRiskDistributionChart(data) {
    if (!ensureChartJS()) {
        return;
    }

    const canvas = document.getElementById(
        "risk-chart"
    );

    if (!canvas) {
        console.error(
            "Risk distribution canvas not found"
        );

        return;
    }

    destroyChart(riskDistributionChart);

    const labels = [
        "Low Risk",
        "Medium Risk",
        "High Risk"
    ];

    const values = [
        Number(data.low) || 0,
        Number(data.medium) || 0,
        Number(data.high) || 0
    ];

    riskDistributionChart = new Chart(
        canvas,
        {
            type: "doughnut",

            data: {
                labels: labels,

                datasets: [
                    {
                        data: values,

                        backgroundColor: [
                            "#00e676",
                            "#ffca28",
                            "#ff5252"
                        ],

                        borderColor:
                            "#111827",

                        borderWidth: 3,

                        hoverOffset: 8
                    }
                ]
            },

            options: {
                responsive: true,

                maintainAspectRatio: false,

                cutout: "68%",

                plugins: {
                    legend: {
                        position: "bottom",

                        labels: {
                            color: "#a8b3cf",

                            padding: 16,

                            usePointStyle: true,

                            pointStyle: "circle"
                        }
                    }
                }
            }
        }
    );
}