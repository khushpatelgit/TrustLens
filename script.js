// ---------------------------------------------------------
// Global State & API Credentials Configuration
// ---------------------------------------------------------
let analysisData = null; // Stores current scan data globally

// DOM Elements
const settingsDrawer = document.getElementById("settingsDrawer");
const drawerOverlay = document.getElementById("drawerOverlay");
const openSettingsBtn = document.getElementById("openSettingsBtn");
const closeSettingsBtn = document.getElementById("closeSettingsBtn");
const saveSettingsBtn = document.getElementById("saveSettingsBtn");
const backendApiUrlInput = document.getElementById("backendApiUrl");
const vtApiKeyInput = document.getElementById("vtApiKey");
const gsbApiKeyInput = document.getElementById("gsbApiKey");
const settingsSaveStatus = document.getElementById("settingsSaveStatus");

// Load Configurations from LocalStorage on load
document.addEventListener("DOMContentLoaded", () => {
    const savedBackendUrl = localStorage.getItem("backend_api_url");
    const savedVtKey = localStorage.getItem("vt_api_key");
    const savedGsbKey = localStorage.getItem("gsb_api_key");
    if (savedBackendUrl) backendApiUrlInput.value = savedBackendUrl;
    if (savedVtKey) vtApiKeyInput.value = savedVtKey;
    if (savedGsbKey) gsbApiKeyInput.value = savedGsbKey;
    
    initNetworkCanvas();
    startTypingAnimation();
    setupMobileMenu();
    setupHeaderScroll();
});

// Settings Drawer Actions
const openDrawer = () => {
    settingsDrawer.classList.add("open");
    drawerOverlay.classList.add("active");
};
const closeDrawer = () => {
    settingsDrawer.classList.remove("open");
    drawerOverlay.classList.remove("active");
};

openSettingsBtn.addEventListener("click", openDrawer);
closeSettingsBtn.addEventListener("click", closeDrawer);
drawerOverlay.addEventListener("click", closeDrawer);

saveSettingsBtn.addEventListener("click", () => {
    const backendUrl = backendApiUrlInput.value.trim();
    const vtKey = vtApiKeyInput.value.trim();
    const gsbKey = gsbApiKeyInput.value.trim();
    
    localStorage.setItem("backend_api_url", backendUrl);
    localStorage.setItem("vt_api_key", vtKey);
    localStorage.setItem("gsb_api_key", gsbKey);
    
    settingsSaveStatus.style.display = "block";
    setTimeout(() => {
        settingsSaveStatus.style.display = "none";
        closeDrawer();
    }, 1500);
});

// Helper to determine active API endpoint URL based on client settings
function getBackendUrl(endpoint) {
    const customUrl = localStorage.getItem("backend_api_url") || "";
    if (customUrl) {
        const base = customUrl.endsWith('/') ? customUrl.slice(0, -1) : customUrl;
        return base + endpoint;
    }
    return endpoint;
}

// ---------------------------------------------------------
// Interactive Canvas Node Particles System
// ---------------------------------------------------------
function initNetworkCanvas() {
    const canvas = document.getElementById("networkCanvas");
    const ctx = canvas.getContext("2d");
    
    let width = canvas.width = window.innerWidth;
    let height = canvas.height = window.innerHeight;
    
    const particles = [];
    const maxParticles = width < 768 ? 40 : 90;
    
    window.addEventListener("resize", () => {
        width = canvas.width = window.innerWidth;
        height = canvas.height = window.innerHeight;
    });

    class Particle {
        constructor() {
            this.x = Math.random() * width;
            this.y = Math.random() * height;
            this.vx = (Math.random() - 0.5) * 0.4;
            this.vy = (Math.random() - 0.5) * 0.4;
            this.radius = Math.random() * 2 + 1;
        }
        
        update() {
            this.x += this.vx;
            this.y += this.vy;
            
            if (this.x < 0 || this.x > width) this.vx *= -1;
            if (this.y < 0 || this.y > height) this.vy *= -1;
        }
        
        draw() {
            ctx.beginPath();
            ctx.arc(this.x, this.y, this.radius, 0, Math.PI * 2);
            ctx.fillStyle = "#00E5FF";
            ctx.fill();
        }
    }
    
    for (let i = 0; i < maxParticles; i++) {
        particles.push(new Particle());
    }
    
    function animate() {
        ctx.clearRect(0, 0, width, height);
        
        particles.forEach((p, idx) => {
            p.update();
            p.draw();
            
            // Draw lines between nearby nodes
            for (let j = idx + 1; j < particles.length; j++) {
                const p2 = particles[j];
                const dx = p.x - p2.x;
                const dy = p.y - p2.y;
                const dist = Math.sqrt(dx * dx + dy * dy);
                
                if (dist < 100) {
                    ctx.beginPath();
                    ctx.moveTo(p.x, p.y);
                    ctx.lineTo(p2.x, p2.y);
                    ctx.strokeStyle = `rgba(0, 229, 255, ${0.12 * (1 - dist / 100)})`;
                    ctx.lineWidth = 0.5;
                    ctx.stroke();
                }
            }
        });
        
        requestAnimationFrame(animate);
    }
    
    animate();
}

// ---------------------------------------------------------
// Navigation & UX Interactions
// ---------------------------------------------------------
function setupHeaderScroll() {
    const header = document.querySelector("header");
    window.addEventListener("scroll", () => {
        if (window.scrollY > 50) {
            header.classList.add("scrolled");
        } else {
            header.classList.remove("scrolled");
        }
        
        // Active link tracking
        const sections = document.querySelectorAll("section");
        const navLinks = document.querySelectorAll("nav a.nav-link");
        let currentSection = "home";
        
        sections.forEach(sec => {
            const secTop = sec.offsetTop - 120;
            if (window.scrollY >= secTop) {
                currentSection = sec.getAttribute("id");
            }
        });
        
        navLinks.forEach(link => {
            link.classList.remove("active");
            if (link.getAttribute("href") === `#${currentSection}`) {
                link.classList.add("active");
            }
        });
    });
}

function setupMobileMenu() {
    const mobileMenuBtn = document.getElementById("mobileMenuBtn");
    const mobileNav = document.getElementById("mobileNav");
    
    mobileMenuBtn.addEventListener("click", () => {
        mobileNav.classList.toggle("open");
        const isOpen = mobileNav.classList.contains("open");
        mobileMenuBtn.innerHTML = isOpen 
            ? '<i class="fa-solid fa-xmark"></i>' 
            : '<i class="fa-solid fa-bars"></i>';
    });
    
    // Close mobile nav when clicking a link
    document.querySelectorAll(".mobile-link").forEach(link => {
        link.addEventListener("click", () => {
            mobileNav.classList.remove("open");
            mobileMenuBtn.innerHTML = '<i class="fa-solid fa-bars"></i>';
        });
    });
}

// Typing placeholder animation
function startTypingAnimation() {
    const input = document.getElementById("urlInput");
    const words = ["google.com", "https://github.com", "paypal-security-update.xyz", "microsoft.com", "unsafe-login-bank.net"];
    let wordIdx = 0;
    let charIdx = 0;
    let isDeleting = false;
    let activePlaceholder = "";
    
    function type() {
        const currentWord = words[wordIdx];
        if (isDeleting) {
            activePlaceholder = currentWord.substring(0, charIdx - 1);
            charIdx--;
        } else {
            activePlaceholder = currentWord.substring(0, charIdx + 1);
            charIdx++;
        }
        
        input.setAttribute("placeholder", "Enter Website: " + activePlaceholder);
        
        let typeSpeed = isDeleting ? 40 : 80;
        
        if (!isDeleting && charIdx === currentWord.length) {
            typeSpeed = 1500; // Hold full word
            isDeleting = true;
        } else if (isDeleting && charIdx === 0) {
            isDeleting = false;
            wordIdx = (wordIdx + 1) % words.length;
            typeSpeed = 500; // Pause before next word
        }
        
        setTimeout(type, typeSpeed);
    }
    
    type();
}

// ---------------------------------------------------------
// Tab Panel Switcher
// ---------------------------------------------------------
document.querySelectorAll(".tab-btn").forEach(btn => {
    btn.addEventListener("click", () => {
        document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
        document.querySelectorAll(".tab-content").forEach(c => c.classList.remove("active"));
        
        btn.classList.add("active");
        const targetTab = btn.getAttribute("data-tab");
        document.getElementById(targetTab).classList.add("active");
    });
});

// ---------------------------------------------------------
// Security Analysis Workflow (Core Logic)
// ---------------------------------------------------------

// Domain/URL validation Regex
function isValidUrl(str) {
    // Matches standard domain names or fully qualified URLs
    const pattern = new RegExp('^(https?:\\/\\/)?'+ // protocol
        '((([a-z\\d]([a-z\\d-]*[a-z\\d])*)\\.)+[a-z]{2,}|'+ // domain name
        '((\\d{1,3}\\.){3}\\d{1,3}))'+ // OR ip (v4) address
        '(\\:\\d+)?(\\/[-a-z\\d%_.~+]*)*'+ // port and path
        '(\\?[;&a-z\\d%_.~+=-]*)?'+ // query string
        '(\\#[-a-z\\d_]*)?$','i'); // fragment locator
    return !!pattern.test(str);
}

// Append log line helper
function logTerminal(text, type = "info") {
    const term = document.getElementById("terminalBody");
    const line = document.createElement("div");
    line.className = `terminal-line ${type}`;
    
    // Add timestamp
    const now = new Date();
    const timeStr = now.toTimeString().split(' ')[0] + "." + String(now.getMilliseconds()).padStart(3, '0');
    line.innerHTML = `<span style="color:#8E9FAA;">[${timeStr}]</span> ${text}`;
    
    term.appendChild(line);
    term.scrollTop = term.scrollHeight; // Auto scroll
}

async function startUrlCheck() {
    const input = document.getElementById("urlInput");
    const errorEl = document.getElementById("inputError");
    const btnText = document.getElementById("btnText");
    const btnSpinner = document.getElementById("btnSpinner");
    const analyzeBtn = document.getElementById("analyzeBtn");
    
    const urlValue = input.value.trim();
    
    // Validate
    if (!urlValue || !isValidUrl(urlValue)) {
        errorEl.style.display = "block";
        input.classList.add("invalid-input");
        return;
    }
    
    errorEl.style.display = "none";
    input.classList.remove("invalid-input");
    
    // UI State resets
    analyzeBtn.disabled = true;
    btnSpinner.classList.remove("hidden");
    btnText.innerHTML = "Auditing...";
    
    const termCard = document.getElementById("terminalCard");
    const termBody = document.getElementById("terminalBody");
    const dashboardContainer = document.getElementById("dashboardContainer");
    
    termCard.classList.remove("hidden");
    dashboardContainer.classList.add("hidden");
    termBody.innerHTML = ""; // Clear logs
    
    // Scroll to terminal smoothly
    document.getElementById("scanner-anchor").scrollIntoView({ behavior: 'smooth' });
    
    // Simulated diagnostic terminal logging
    logTerminal("TRUSTLENS SECURE SHIELD DIAGNOSTIC DEPLOYED.", "success");
    await new Promise(r => setTimeout(r, 400));
    logTerminal(`Validating target network address parameters: "${urlValue}"`);
    await new Promise(r => setTimeout(r, 450));
    logTerminal("Connecting to diagnostic engine at endpoint /analyze...", "info");
    
    const startTime = Date.now();
    
    // Gather client configured keys
    const vtKey = localStorage.getItem("vt_api_key") || "";
    const gsbKey = localStorage.getItem("gsb_api_key") || "";
    
    const headers = { "Content-Type": "application/json" };
    if (vtKey) headers["X-VirusTotal-Key"] = vtKey;
    if (gsbKey) headers["X-SafeBrowsing-Key"] = gsbKey;

    try {
        // Run parallel logs to look active
        const logPromise1 = async () => {
            await new Promise(r => setTimeout(r, 400));
            logTerminal("Performing domain resolution checks & DNS records query...");
            await new Promise(r => setTimeout(r, 500));
            logTerminal("Auditing TLS/SSL handshake parameters on port 443...", "info");
            await new Promise(r => setTimeout(r, 550));
            logTerminal("Querying root WHOIS database records for domain registration age...");
        };
        
        const logPromise2 = async () => {
            await new Promise(r => setTimeout(r, 1500));
            logTerminal("Scanning common connection listener ports (80, 443, 21, 22, 8080)...", "info");
            await new Promise(r => setTimeout(r, 600));
            logTerminal("Running reputational pattern audits against phishing signatures...", "warn");
        };

        logPromise1();
        logPromise2();

        const response = await fetch(getBackendUrl("/analyze"), {
            method: "POST",
            headers: headers,
            body: JSON.stringify({ url: urlValue })
        });
        
        const elapsed = Date.now() - startTime;
        
        if (!response.ok) {
            const errBody = await response.json();
            throw new Error(errBody.error || "Internal assessment engine error");
        }
        
        analysisData = await response.json();
        
        // Final completion logs
        logTerminal(`[SUCCESS] Backend diagnostic resolved in ${elapsed}ms`, "success");
        await new Promise(r => setTimeout(r, 300));
        logTerminal("Compiling trust vector values...", "info");
        await new Promise(r => setTimeout(r, 400));
        logTerminal("Generating AI cybersecurity recommendations...", "success");
        await new Promise(r => setTimeout(r, 300));
        logTerminal("Assessment report loaded successfully. Launching visual HUD panel.", "success");
        
        // Show dashboard after final log delay
        setTimeout(() => {
            termCard.classList.add("hidden");
            displayDashboard(analysisData);
            
            // Scroll to dashboard
            dashboardContainer.scrollIntoView({ behavior: 'smooth', block: 'start' });
            
            // Clean buttons
            analyzeBtn.disabled = false;
            btnSpinner.classList.add("hidden");
            btnText.innerHTML = '<i class="fa-solid fa-circle-nodes"></i> Analyze';
        }, 800);
        
    } catch (error) {
        logTerminal(`[CRITICAL ERROR] Scanner terminated: ${error.message}`, "err");
        analyzeBtn.disabled = false;
        btnSpinner.classList.add("hidden");
        btnText.innerHTML = '<i class="fa-solid fa-circle-nodes"></i> Analyze';
    }
}

// ---------------------------------------------------------
// Dashboard Rendering & Visual Counters Animation
// ---------------------------------------------------------
function displayDashboard(data) {
    const dashboard = document.getElementById("dashboardContainer");
    dashboard.classList.remove("hidden");
    
    // Overall Trust Score count-up
    animateScoreHUD(data.score);
    
    // Trust Status Badge configuration
    const badge = document.getElementById("trustBadge");
    badge.innerText = data.status;
    badge.className = "trust-badge"; // Reset classes
    
    let badgeColor = "#FF3366"; // Danger Red
    if (data.score >= 85) {
        badge.classList.add("low-risk"); // Apply styled border colors
        badgeColor = "#00FF99"; // Neon Green
    } else if (data.score >= 65) {
        badgeColor = "#00E5FF"; // Cyan
    } else if (data.score >= 45) {
        badgeColor = "#FF9900"; // Orange Warning
    }
    
    badge.style.color = badgeColor;
    badge.style.border = `2px solid ${badgeColor}`;
    badge.style.boxShadow = `0 0 10px rgba(${hexToRgb(badgeColor)}, 0.15)`;
    
    // Risk Rating Badge
    const riskBadge = document.getElementById("riskBadge");
    riskBadge.innerText = `${data.risk_level} Risk`;
    riskBadge.className = `badge-risk ${data.risk_level.toLowerCase()}`;
    
    // AI Recommendation (Supports simple HTML inline formatting)
    const recText = document.getElementById("aiRecommendationText");
    // Parse markdown strong symbols ** to HTML strong
    let formattedRec = data.recommendation;
    formattedRec = formattedRec.replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>');
    recText.innerHTML = formattedRec;
    
    // SSL Tab Details
    document.getElementById("sslValidVal").innerHTML = data.ssl.valid 
        ? '<span style="color:#00FF99;"><i class="fa-solid fa-circle-check"></i> Valid Certificate</span>' 
        : `<span style="color:#FF3366;"><i class="fa-solid fa-circle-xmark"></i> ${data.ssl.status_text}</span>`;
    
    document.getElementById("sslIssuerVal").innerText = data.ssl.issuer;
    
    document.getElementById("httpsStatusVal").innerHTML = data.https === "Enabled"
        ? '<span style="color:#00FF99;"><i class="fa-solid fa-circle-check"></i> Enabled (Encrypted Connections)</span>'
        : '<span style="color:#FF9900;"><i class="fa-solid fa-triangle-exclamation"></i> Disabled (Cleartext connections)</span>';
        
    document.getElementById("sslExpiryVal").innerText = data.ssl.expiry_date;
    
    // Days remaining progress bar
    const remainingDays = data.ssl.days_remaining;
    document.getElementById("sslDaysVal").innerText = `${remainingDays} days remaining`;
    const percentRemaining = Math.min(100, Math.max(0, (remainingDays / 365) * 100));
    const bar = document.getElementById("sslWindowBar");
    bar.style.width = `${percentRemaining}%`;
    if (percentRemaining < 15) {
        bar.style.background = "var(--danger)";
    } else if (percentRemaining < 40) {
        bar.style.background = "var(--warning)";
    } else {
        bar.style.background = "linear-gradient(90deg, var(--primary), var(--accent))";
    }
    
    // WHOIS Tab Details
    document.getElementById("whoisRegistrarVal").innerText = data.whois.registrar;
    document.getElementById("whoisAgeVal").innerText = data.whois.domain_age;
    document.getElementById("whoisCreationVal").innerText = data.whois.creation_date;
    document.getElementById("whoisExpiryVal").innerText = data.whois.expiry_date;
    document.getElementById("whoisOrgVal").innerText = data.whois.organization;
    document.getElementById("whoisCountryVal").innerText = data.whois.country;
    
    // Diagnostics Tab Details
    document.getElementById("netIpVal").innerText = data.ip_address;
    document.getElementById("netIspVal").innerText = data.hosting_provider;
    document.getElementById("netReachableVal").innerHTML = data.reachability === "Reachable"
        ? '<span style="color:#00FF99;"><i class="fa-solid fa-circle-check"></i> Reachable</span>'
        : '<span style="color:#FF3366;"><i class="fa-solid fa-circle-xmark"></i> Unreachable / Offline</span>';
    document.getElementById("netLatencyVal").innerText = data.response_time;
    
    // Render Open Ports badges
    const portsContainer = document.getElementById("netPortsList");
    portsContainer.innerHTML = ""; // Clear
    const commonPorts = [80, 443, 21, 22, 8080];
    commonPorts.forEach(port => {
        const badge = document.createElement("span");
        const isOpen = data.open_ports.includes(port);
        badge.className = `port-badge ${isOpen ? 'open' : 'closed'}`;
        badge.innerHTML = isOpen 
            ? `<i class="fa-solid fa-lock-open"></i> Port ${port}: OPEN` 
            : `<i class="fa-solid fa-lock"></i> Port ${port}: CLOSED`;
        portsContainer.appendChild(badge);
    });
    
    // Third Party API Tab Details
    const apiMode = document.getElementById("apiModeVal");
    const vtStatus = document.getElementById("vtStatusVal");
    const vtRatio = document.getElementById("vtRatioVal");
    const gsbStatus = document.getElementById("gsbStatusVal");
    
    let isVtAvail = data.virustotal.available;
    let isGsbAvail = data.safe_browsing.available;
    
    if (isVtAvail || isGsbAvail) {
        apiMode.innerHTML = '<span style="color:#00E5FF;"><i class="fa-solid fa-circle-check"></i> Connected Security APIs</span>';
    } else {
        apiMode.innerText = "Offline Engine (Standard Core Model)";
    }
    
    vtStatus.innerHTML = isVtAvail 
        ? '<span style="color:#00FF99;"><i class="fa-solid fa-circle-check"></i> Connected</span>' 
        : '<span style="color:#8E9FAA;">Not Configured</span>';
        
    vtRatio.innerText = isVtAvail ? data.virustotal.ratio : "N/A";
    
    gsbStatus.innerHTML = isGsbAvail 
        ? (data.safe_browsing.status === "Clean" 
            ? '<span style="color:#00FF99;"><i class="fa-solid fa-circle-check"></i> Clean Listing</span>' 
            : `<span style="color:#FF3366;"><i class="fa-solid fa-triangle-exclamation"></i> ${data.safe_browsing.status}</span>`)
        : '<span style="color:#8E9FAA;">Not Configured</span>';
}

// Animate Circular HUD counter & path offset
function animateScoreHUD(targetScore) {
    const scoreNum = document.getElementById("scoreNum");
    const progressCircle = document.getElementById("scoreCircleProgress");
    
    // Count up animation
    let currentScore = 0;
    const duration = 1200; // ms
    const increment = targetScore / (duration / 16); // ~60fps
    
    const counter = setInterval(() => {
        currentScore += increment;
        if (currentScore >= targetScore) {
            scoreNum.innerText = targetScore;
            clearInterval(counter);
        } else {
            scoreNum.innerText = Math.floor(currentScore);
        }
    }, 16);
    
    // Circle offset animation
    const circumference = 534; // stroke-dasharray value in style.css
    const offset = circumference - (circumference * targetScore / 100);
    progressCircle.style.strokeDashoffset = offset;
    
    // Color categorization for circular SVG stroke
    let scoreColor = '#FF3366'; // Red
    if (targetScore >= 85) {
        scoreColor = '#00FF99'; // Green
    } else if (targetScore >= 65) {
        scoreColor = '#00E5FF'; // Cyan
    } else if (targetScore >= 45) {
        scoreColor = '#FF9900'; // Orange
    }
    progressCircle.style.stroke = scoreColor;
    progressCircle.style.filter = `drop-shadow(0 0 8px ${scoreColor})`;
}

// Helper to convert hex to RGB values
function hexToRgb(hex) {
    // Expand shorthand form (e.g. "03F") to full form (e.g. "0033FF")
    const shorthandRegex = /^#?([a-f\d])([a-f\d])([a-f\d])$/i;
    hex = hex.replace(shorthandRegex, (m, r, g, b) => r + r + g + g + b + b);
    
    const result = /^#?([a-f\d]{2})([a-f\d]{2})([a-f\d]{2})$/i.exec(hex);
    return result 
        ? `${parseInt(result[1], 16)}, ${parseInt(result[2], 16)}, ${parseInt(result[3], 16)}` 
        : "0, 229, 255";
}

// ---------------------------------------------------------
// PDF Security Report Exporter
// ---------------------------------------------------------
const downloadPdfBtn = document.getElementById("downloadPdfBtn");
downloadPdfBtn.addEventListener("click", async () => {
    if (!analysisData) return;
    
    // Block trigger state
    downloadPdfBtn.disabled = true;
    const oldHtml = downloadPdfBtn.innerHTML;
    downloadPdfBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Compiling PDF...';
    
    try {
        const response = await fetch(getBackendUrl("/generate-pdf"), {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify(analysisData)
        });
        
        if (!response.ok) throw new Error("Could not retrieve PDF binary");
        
        const blob = await response.blob();
        const downloadUrl = window.URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = downloadUrl;
        a.download = `TrustLens_Report_${analysisData.hostname}.pdf`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        window.URL.revokeObjectURL(downloadUrl);
        
    } catch (e) {
        alert(`Error downloading report: ${e.message}`);
    } finally {
        downloadPdfBtn.disabled = false;
        downloadPdfBtn.innerHTML = oldHtml;
    }
});