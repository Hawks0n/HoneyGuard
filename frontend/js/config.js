// Dashboard settings. The dashboard is served by the backend at /ui/, so the
// API is on the same origin and API_BASE stays empty. Set it only when the
// page is hosted somewhere else (and add that origin to
// HONEYGUARD_CORS_ORIGINS on the backend).
window.HONEYGUARD_CONFIG = {
    API_BASE: "",
    REFRESH_MS: 15000,
    PAGE_SIZE: 25,
    CHAIN_BLOCKS_SHOWN: 28
};
