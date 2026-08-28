// ============================================
// API CONFIGURATION
// ============================================

// FastAPI backend base URL
const API_BASE_URL = "http://127.0.0.1:8000";


// ============================================
// API ENDPOINTS
// ============================================

const API_ENDPOINTS = {
    // Dashboard
    stats: `${API_BASE_URL}/dashboard/stats`,
    protocols: `${API_BASE_URL}/dashboard/protocols`,
    attackTypes: `${API_BASE_URL}/dashboard/attack-types`,
    riskDistribution: `${API_BASE_URL}/dashboard/risk-distribution`,
    recentAttacks: `${API_BASE_URL}/dashboard/recent-attacks`,
    attackTimeline: `${API_BASE_URL}/dashboard/attack-timeline`,

    // Blockchain
    blockchainVerify: `${API_BASE_URL}/blockchain/verify`,
    blockchainBlocks: `${API_BASE_URL}/blockchain/blocks`
};


// ============================================
// DASHBOARD SETTINGS
// ============================================

const DASHBOARD_CONFIG = {
    refreshInterval: 15000,
    recentAttacksLimit: 10
};