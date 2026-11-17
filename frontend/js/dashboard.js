// ============================================
// API HELPER
// ============================================

const API_TIMEOUT = 10000;


async function fetchAPI(url) {
    const controller = new AbortController();

    const timeoutId = setTimeout(
        () => controller.abort(),
        API_TIMEOUT
    );

    try {
        const response = await fetch(url, {
            headers: {
                Accept: "application/json"
            },
            signal: controller.signal
        });

        if (!response.ok) {
            throw new Error(
                `API request failed: ${response.status} ${response.statusText}`
            );
        }

        return await response.json();

    } catch (error) {

        if (error.name === "AbortError") {
            throw new Error(
                `API request timed out after ${API_TIMEOUT / 1000} seconds`
            );
        }

        throw error;

    } finally {
        clearTimeout(timeoutId);
    }
}


// ============================================
// SAFE DOM HELPERS
// ============================================

function getElement(elementId) {
    return document.getElementById(elementId);
}


function setText(elementId, value) {
    const element = getElement(elementId);

    if (element) {
        element.textContent = value;
    }
}


function escapeHTML(value) {
    const div = document.createElement("div");

    div.textContent = String(value ?? "");

    return div.innerHTML;
}


// ============================================
// DASHBOARD STATISTICS
// ============================================

async function loadDashboardStats() {
    const data = await fetchAPI(
        API_ENDPOINTS.stats
    );

    const totalAttacks =
        Number(data.total_attacks ?? 0);

    const highRiskAttacks =
        Number(data.high_risk_attacks ?? 0);

    const averageRisk =
        Number(data.average_risk_score ?? 0);

    setText(
        "total-attacks",
        totalAttacks
    );

    setText(
        "high-risk-attacks",
        highRiskAttacks
    );

    setText(
        "average-risk-score",
        averageRisk.toFixed(2)
    );

    updateThreatLevel(averageRisk);
}


// ============================================
// THREAT LEVEL
// ============================================

function updateThreatLevel(score) {
    const threatLevel =
        getElement("threat-level");

    const threatScore =
        getElement("threat-score");

    const threatCircle =
        getElement("threat-circle");

    const normalizedScore =
        Math.max(
            0,
            Math.min(
                100,
                Number(score) || 0
            )
        );

    if (threatScore) {
        threatScore.textContent =
            normalizedScore.toFixed(1);
    }

    if (!threatLevel) {
        return;
    }

    threatCircle?.classList.remove(
        "threat-low",
        "threat-medium",
        "threat-high"
    );

    if (normalizedScore >= 70) {

        threatLevel.textContent = "HIGH";

        threatCircle?.classList.add(
            "threat-high"
        );

    } else if (normalizedScore >= 30) {

        threatLevel.textContent = "MEDIUM";

        threatCircle?.classList.add(
            "threat-medium"
        );

    } else {

        threatLevel.textContent = "LOW";

        threatCircle?.classList.add(
            "threat-low"
        );
    }
}


// ============================================
// BLOCKCHAIN STATUS
// ============================================

async function loadBlockchainStatus() {
    const data = await fetchAPI(
        API_ENDPOINTS.blockchainVerify
    );

    const isValid =
        Boolean(data.valid);

    const totalBlocks =
        Number(data.total_blocks ?? 0);

    const blockchainCard =
        getElement("blockchain-status");

    const blockchainBadge =
        getElement("blockchain-badge");

    blockchainCard?.classList.remove(
        "blockchain-verified",
        "blockchain-invalid"
    );

    blockchainBadge?.classList.remove(
        "verified",
        "invalid"
    );


    if (isValid) {

        setText(
            "blockchain-valid",
            "VERIFIED"
        );

        setText(
            "blockchain-badge",
            "VERIFIED"
        );

        setText(
            "blockchain-message",
            "Blockchain integrity verified successfully."
        );

        blockchainCard?.classList.add(
            "blockchain-verified"
        );

        blockchainBadge?.classList.add(
            "verified"
        );

    } else {

        setText(
            "blockchain-valid",
            "COMPROMISED"
        );

        setText(
            "blockchain-badge",
            "FAILED"
        );

        setText(
            "blockchain-message",
            "Blockchain integrity verification failed."
        );

        blockchainCard?.classList.add(
            "blockchain-invalid"
        );

        blockchainBadge?.classList.add(
            "invalid"
        );
    }


    setText(
        "total-blocks",
        `${totalBlocks} block${totalBlocks === 1 ? "" : "s"}`
    );
}


// ============================================
// CHART DATA LOADERS
// ============================================

async function loadAttackTimeline() {
    const data = await fetchAPI(
        API_ENDPOINTS.attackTimeline
    );

    if (
        typeof createAttackTimelineChart ===
        "function"
    ) {
        createAttackTimelineChart(data);
    }
}


async function loadProtocolDistribution() {
    const data = await fetchAPI(
        API_ENDPOINTS.protocols
    );

    if (
        typeof createProtocolChart ===
        "function"
    ) {
        createProtocolChart(data);
    }
}


async function loadAttackTypeDistribution() {
    const data = await fetchAPI(
        API_ENDPOINTS.attackTypes
    );

    if (
        typeof createAttackTypeChart ===
        "function"
    ) {
        createAttackTypeChart(data);
    }
}


async function loadRiskDistribution() {
    const data = await fetchAPI(
        API_ENDPOINTS.riskDistribution
    );

    if (
        typeof createRiskDistributionChart ===
        "function"
    ) {
        createRiskDistributionChart(data);
    }
}


// ============================================
// RISK HELPERS
// ============================================

function getRiskLevel(score) {
    const riskScore =
        Number(score) || 0;

    if (riskScore >= 70) {
        return "high";
    }

    if (riskScore >= 30) {
        return "medium";
    }

    return "low";
}


function formatTimestamp(timestamp) {
    if (!timestamp) {
        return "N/A";
    }

    const date =
        new Date(timestamp);

    if (Number.isNaN(date.getTime())) {
        return "Invalid date";
    }

    return date.toLocaleString();
}


// ============================================
// RECENT ATTACKS
// ============================================

async function loadRecentAttacks() {
    const limit =
        Number(
            DASHBOARD_CONFIG.recentAttacksLimit
        ) || 10;

    const attacks = await fetchAPI(
        `${API_ENDPOINTS.recentAttacks}?limit=${limit}`
    );

    const tableBody =
        getElement("recent-attacks-body");

    if (!tableBody) {
        throw new Error(
            "Recent attacks table body not found"
        );
    }

    tableBody.innerHTML = "";


    if (
        !Array.isArray(attacks) ||
        attacks.length === 0
    ) {
        tableBody.innerHTML = `
            <tr>
                <td colspan="7">
                    No attacks recorded yet
                </td>
            </tr>
        `;

        return;
    }


    attacks.forEach((attack) => {
        const row =
            document.createElement("tr");

        const riskScore =
            Number(attack.risk_score ?? 0);

        const riskLevel =
            getRiskLevel(riskScore);

        const blockchainStatus =
            attack.block_hash
                ? "✓ Logged"
                : "Pending";

        row.innerHTML = `
            <td>
                ${escapeHTML(
                    formatTimestamp(
                        attack.timestamp
                    )
                )}
            </td>

            <td>
                ${escapeHTML(
                    attack.source_ip ?? "N/A"
                )}
            </td>

            <td>
                <span class="protocol-badge">
                    ${escapeHTML(
                        attack.protocol ?? "Unknown"
                    )}
                </span>
            </td>

            <td>
                ${escapeHTML(
                    attack.service ?? "Unknown"
                )}
            </td>

            <td>
                ${escapeHTML(
                    attack.attack_type ?? "Unknown"
                )}
            </td>

            <td>
                <span
                    class="risk-badge risk-${riskLevel}"
                >
                    ${riskScore}
                </span>
            </td>

            <td>
                <span class="block-status">
                    ${blockchainStatus}
                </span>
            </td>
        `;

        tableBody.appendChild(row);
    });
}


// ============================================
// SYSTEM STATUS
// ============================================

function setSystemStatus(status) {
    const statusElement =
        getElement("system-status");

    const statusDot =
        getElement("system-status-dot");

    if (statusElement) {
        statusElement.textContent = status;
    }

    statusDot?.classList.remove(
        "status-online",
        "status-error",
        "status-syncing"
    );

    if (status === "ONLINE") {

        statusDot?.classList.add(
            "status-online"
        );

    } else if (status === "API ERROR") {

        statusDot?.classList.add(
            "status-error"
        );

    } else {

        statusDot?.classList.add(
            "status-syncing"
        );
    }
}


// ============================================
// LIVE CLOCK
// ============================================

function updateClock() {
    const clock =
        getElement("current-time");

    if (!clock) {
        return;
    }

    clock.textContent =
        new Date().toLocaleString();
}


// ============================================
// INDIVIDUAL SAFE LOADER
// ============================================

async function loadSafely(
    name,
    loader
) {
    try {

        await loader();

        return {
            name,
            success: true
        };

    } catch (error) {

        console.error(
            `${name} failed:`,
            error
        );

        return {
            name,
            success: false,
            error
        };
    }
}


// ============================================
// COMPLETE DASHBOARD LOAD
// ============================================

let isDashboardLoading = false;


async function loadDashboard() {
    if (isDashboardLoading) {
        console.log(
            "Dashboard refresh skipped: previous refresh still running"
        );

        return;
    }

    isDashboardLoading = true;

    setSystemStatus("SYNCING...");


    try {

        const results =
            await Promise.all([
                loadSafely(
                    "Dashboard statistics",
                    loadDashboardStats
                ),

                loadSafely(
                    "Blockchain status",
                    loadBlockchainStatus
                ),

                loadSafely(
                    "Attack timeline",
                    loadAttackTimeline
                ),

                loadSafely(
                    "Protocol distribution",
                    loadProtocolDistribution
                ),

                loadSafely(
                    "Attack type distribution",
                    loadAttackTypeDistribution
                ),

                loadSafely(
                    "Risk distribution",
                    loadRiskDistribution
                ),

                loadSafely(
                    "Recent attacks",
                    loadRecentAttacks
                )
            ]);


        const failedRequests =
            results.filter(
                (result) =>
                    !result.success
            );

        if (
            failedRequests.length === 0
        ) {

            setSystemStatus("ONLINE");

            console.log(
                "Dashboard updated successfully"
            );

        } else {

            setSystemStatus(
                "PARTIAL ERROR"
            );

            console.warn(
                "Some dashboard components failed:",
                failedRequests
            );
        }

    } catch (error) {

        console.error(
            "Unexpected dashboard error:",
            error
        );

        setSystemStatus(
            "API ERROR"
        );

    } finally {

        isDashboardLoading = false;
    }
}


// ============================================
// INITIALIZATION
// ============================================

document.addEventListener(
    "DOMContentLoaded",
    () => {

        console.log(
            "HONEYGUARD dashboard initialized"
        );


        updateClock();

        setInterval(
            updateClock,
            1000
        );


        loadDashboard();


        setInterval(
            loadDashboard,
            DASHBOARD_CONFIG.refreshInterval
        );
    }
);