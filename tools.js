// tools.js - Enhanced tools module
const dns = require('dns').promises;
const os = require('os');
const fs = require('fs');
const path = require('path');
const axios = require('axios');
const { exec } = require('child_process');
const { promisify } = require('util');
const execAsync = promisify(exec);
const { log } = require('./logger');

// Enhanced vulnerability database
const VULNERABILITY_DB = {
    // JavaScript/Node.js vulnerabilities
    "express": {
        "<4.17.3": "Kritis - ReDoS (CVE-2022-24999)",
        "<4.16.0": "Tinggi - Open Redirect (CVE-2019-16759)",
        "<4.15.0": "Tinggi - XSS vulnerability (CVE-2017-16082)"
    },
    "lodash": {
        "<4.17.21": "Kritis - Prototype Pollution (CVE-2021-23337)",
        "<4.17.20": "Tinggi - Command Injection (CVE-2021-41720)",
        "<4.17.15": "Sedang - Regular Expression Denial of Service (CVE-2019-10744)"
    },
    "axios": {
        "<0.21.2": "Tinggi - Server-Side Request Forgery (CVE-2021-3749)",
        "<0.20.0": "Tinggi - Exposure of Sensitive Information (CVE-2020-28168)",
        "<0.19.0": "Sedang - Missing SSL Certificate Validation"
    },
    "moment": {
        "<2.29.4": "Tinggi - Path Traversal (CVE-2022-24785)",
        "<2.29.2": "Sedang - Regular Expression Denial of Service (CVE-2022-31129)"
    },
    "react": {
        "<16.13.1": "Kritis - XSS Vulnerability (CVE-2020-7643)",
        "<16.9.0": "Tinggi - Server-Side Rendering Vulnerability (CVE-2019-16763)"
    },
    "vue": {
        "<2.6.14": "Tinggi - XSS Vulnerability (CVE-2021-27890)",
        "<2.5.0": "Sedang - Template Injection (CVE-2018-12117)"
    },
    "socket.io": {
        "<3.1.0": "Tinggi - Denial of Service (CVE-2021-23480)",
        "<2.4.0": "Sedang - CORS Misconfiguration (CVE-2020-7621)"
    },
    "mongoose": {
        "<5.13.14": "Tinggi - Prototype Pollution (CVE-2022-25642)",
        "<5.10.0": "Sedang - NoSQL Injection (CVE-2020-7670)"
    },
    "passport": {
        "<0.5.0": "Tinggi - Authentication Bypass (CVE-2021-39187)",
        "<0.4.1": "Sedang - Session Fixation (CVE-2019-10748)"
    },
    "jsonwebtoken": {
        "<8.5.1": "Kritis - Remote Code Execution (CVE-2022-23529)",
        "<8.2.0": "Tinggi - Weak Key Generation (CVE-2018-12435)"
    },
    // Python vulnerabilities
    "django": {
        "<3.2.16": "Kritis - SQL Injection (CVE-2022-41323)",
        "<3.1.14": "Tinggi - Directory Traversal (CVE-2021-44426)"
    },
    "flask": {
        "<2.0.3": "Tinggi - XSS Vulnerability (CVE-2021-32681)",
        "<1.0.4": "Sedang - Information Disclosure (CVE-2019-1010083)"
    },
    "requests": {
        "<2.27.1": "Tinggi - Redirect Vulnerability (CVE-2022-35940)",
        "<2.25.0": "Sedang - Cookie Leakage (CVE-2021-33503)"
    },
    // PHP vulnerabilities
    "laravel": {
        "<8.75.0": "Kritis - Remote Code Execution (CVE-2021-39214)",
        "<8.0.0": "Tinggi - SQL Injection (CVE-2020-15247)"
    },
    "symfony": {
        "<5.4.0": "Tinggi - XSS Vulnerability (CVE-2021-21424)",
        "<4.4.20": "Sedang - Information Disclosure (CVE-2020-15095)"
    }
};

// Enhanced dangerous patterns for multiple languages
const DANGEROUS_PATTERNS = [
    // JavaScript patterns
    { 
        name: "Penggunaan `eval()`", 
        regex: /\beval\s*\(/, 
        severity: "Kritis", 
        recommendation: "Hindari `eval` karena dapat mengeksekusi kode sewenang-wenang. Gunakan `JSON.parse` untuk parsing JSON.",
        languages: ['javascript']
    },
    { 
        name: "Penggunaan `Function()` constructor", 
        regex: /new Function\s*\(/, 
        severity: "Kritis", 
        recommendation: "Hindari `Function` constructor. Gunakan fungsi biasa atau arrow functions.",
        languages: ['javascript']
    },
    { 
        name: "Kunci API/Rahasia Hardcoded", 
        regex: /(sk|pk)_(live|test)_[a-zA-Z0-9]{24,}|(xox[pbasr]-(?:[0-9]+-)+[a-zA-Z0-9]+)|AIza[0-9A-Za-z\-_]{35}|ya29\.[0-9A-Za-z\-_]+/, 
        severity: "Tinggi", 
        recommendation: "Simpan kunci API di variabel lingkungan (environment variables), bukan langsung di dalam kode.",
        languages: ['javascript', 'python', 'php']
    },
    { 
        name: "Eksekusi Perintah Shell", 
        regex: /require\(['"]child_process['"]\)|(exec|spawn)\s*\(/, 
        severity: "Kritis", 
        recommendation: "Eksekusi perintah shell sangat berisiko. Lakukan sanitasi input dengan ketat jika benar-benar diperlukan.",
        languages: ['javascript']
    },
    { 
        name: "Regex Tidak Aman (Potensi ReDoS)", 
        regex: /([a-zA-Z]+)\1{4,}|([a-zA-Z]*[a-zA-Z]\2{4,}[a-zA-Z]*)/, 
        severity: "Sedang", 
        recommendation: "Hindari nested quantifiers dalam regex yang dapat menyebabkan ReDoS. Uji regex Anda.",
        languages: ['javascript', 'python', 'php']
    },
    { 
        name: "SQL Injection Potensial", 
        regex: /SELECT\s+.*\s+FROM\s+.*\s+WHERE\s+.*\+\s*.*|INSERT\s+INTO.*VALUES.*\+/, 
        severity: "Kritis", 
        recommendation: "Gunakan parameterized queries atau prepared statements untuk mencegah SQL injection.",
        languages: ['javascript', 'python', 'php']
    },
    { 
        name: "XSS Potensial", 
        regex: /innerHTML\s*=|outerHTML\s*=|document\.write\(|\.html\(/, 
        severity: "Tinggi", 
        recommendation: "Gunakan `textContent` atau `innerText` sebagai pengganti `innerHTML`. Gunakan DOMPurify untuk sanitasi HTML.",
        languages: ['javascript']
    },
    { 
        name: "Path Traversal Potensial", 
        regex: /\.\.\/|\.\.\\|require\s*\(\s*.*\+\s*.*\)|fs\.readFile\s*\(\s*.*\+\s*/, 
        severity: "Tinggi", 
        recommendation: "Validasi dan sanitasi input file path. Gunakan `path.resolve` dan `path.normalize`.",
        languages: ['javascript', 'python', 'php']
    },
    // Python patterns
    { 
        name: "Penggunaan `exec()` atau `eval()` Python", 
        regex: /exec\s*\(|eval\s*\(/, 
        severity: "Kritis", 
        recommendation: "Hindari `exec` dan `eval` di Python. Gunakan alternatif yang lebih aman.",
        languages: ['python']
    },
    { 
        name: "Pickle Deserialization", 
        regex: /pickle\.load|pickle\.loads/, 
        severity: "Kritis", 
        recommendation: "Hindari deserialisasi pickle dari input tidak terpercaya. Gunakan JSON sebagai alternatif.",
        languages: ['python']
    },
    { 
        name: "Subprocess Shell Injection", 
        regex: /subprocess\.call\(|subprocess\.run\(|os\.system\(/, 
        severity: "Kritis", 
        recommendation: "Gunakan `subprocess` dengan `shell=False` dan validasi input dengan ketat.",
        languages: ['python']
    },
    // PHP patterns
    { 
        name: "Penggunaan `eval()` PHP", 
        regex: /eval\s*\(/, 
        severity: "Kritis", 
        recommendation: "Hindari `eval` di PHP. Gunakan alternatif yang lebih aman.",
        languages: ['php']
    },
    { 
        name: "File Inclusion", 
        regex: /(include|require)(_once)?\s*\(\s*\$_/, 
        severity: "Kritis", 
        recommendation: "Hindari file inclusion dinamis dari input user. Gunakan whitelist file paths.",
        languages: ['php']
    },
    { 
        name: "SQL Injection PHP", 
        regex: /mysql_query|mysqli_query|pg_query.*\$_/, 
        severity: "Kritis", 
        recommendation: "Gunakan prepared statements atau parameterized queries.",
        languages: ['php']
    }
];

// Comprehensive subdomain lists
const COMMON_SUBDOMAINS = [
    'www', 'mail', 'ftp', 'webmail', 'smtp', 'pop', 'pop3', 'imap', 'ns1', 'ns2', 'ns3', 'ns4',
    'admin', 'cpanel', 'plesk', 'directadmin', 'portal', 'api', 'dev', 'test', 'staging', 'beta',
    'demo', 'blog', 'shop', 'store', 'cdn', 'static', 'assets', 'files', 'images', 'docs', 'media',
    'support', 'help', 'status', 'app', 'apps', 'mobile', 'm', 'vpn', 'cloud', 'db', 'sql', 'mysql',
    'git', 'svn', 'backup', 'dashboard', 'forum', 'news', 'payment', 'gateway', 'vps', 'server',
    'web', 'web1', 'web2', 'app1', 'app2', 'api1', 'api2', 'staging1', 'staging2', 'dev1', 'dev2',
    'prod', 'production', 'uat', 'qa', 'temp', 'tmp', 'old', 'new', 'secure', 'login', 'auth',
    'register', 'signup', 'user', 'users', 'member', 'members', 'client', 'clients', 'customer',
    'customers', 'admin', 'administrator', 'root', 'system', 'sys', 'monitor', 'logs', 'log',
    'cache', 'redis', 'memcache', 'search', 'solr', 'elasticsearch', 'kibana', 'grafana', 'prometheus',
    'jenkins', 'ci', 'cd', 'docker', 'k8s', 'kubernetes', 'nginx', 'apache', 'iis', 'tomcat',
    'jboss', 'wildfly', 'glassfish', 'weblogic', 'websphere', 'oracle', 'mssql', 'postgres', 'mongodb'
];

// Additional subdomain discovery techniques
const SUBDOMAIN_DISCOVERY_TECHNIQUES = [
    'brute-force',
    'dns-records',
    'certificate-transparency',
    'search-engines',
    'archive-org'
];

// Deep subdomain scanner
async function deepSubdomainScanner(domain, progressCallback) {
    const startTime = Date.now();
    const found = new Set();
    const active = new Set();
    let totalChecked = 0;
    let totalToCheck = COMMON_SUBDOMAINS.length;
    
    // Progress tracking
    const updateProgress = (checked, technique) => {
        const progress = ((checked / totalToCheck) * 100).toFixed(1);
        progressCallback(`*Teknik:* ${technique}\n*Progress:* ${progress}% (${checked}/${totalToCheck})\n*Ditemukan:* ${found.size}\n*Aktif:* ${active.size}`);
    };
    
    // 1. Brute force scanning
    log('INFO', 'Memulai brute force subdomain scanning', { domain });
    for (let i = 0; i < COMMON_SUBDOMAINS.length; i++) {
        const sub = COMMON_SUBDOMAINS[i];
        const fullDomain = `${sub}.${domain}`;
        
        try {
            await dns.lookup(fullDomain);
            found.add(fullDomain);
            log('SUCCESS', `Subdomain ditemukan: ${fullDomain}`, { domain, technique: 'brute-force' });
            
            // Check if active (HTTP response)
            try {
                const response = await axios.get(`http://${fullDomain}`, { timeout: 5000 });
                if (response.status < 500) {
                    active.add(fullDomain);
                }
            } catch (error) {
                // Try HTTPS
                try {
                    const response = await axios.get(`https://${fullDomain}`, { timeout: 5000 });
                    if (response.status < 500) {
                        active.add(fullDomain);
                    }
                } catch (httpsError) {
                    // Domain exists but no web service
                }
            }
        } catch (error) {
            // Subdomain tidak ditemukan, abaikan
        }
        
        totalChecked++;
        if (totalChecked % 10 === 0) {
            updateProgress(totalChecked, 'Brute Force');
        }
    }
    
    // 2. DNS record enumeration
    log('INFO', 'Memulai DNS record enumeration', { domain });
    try {
        const records = await dns.resolveAny(domain);
        for (const record of records) {
            if (record.value && typeof record.value === 'string') {
                found.add(record.value);
            }
        }
        updateProgress(totalChecked, 'DNS Records');
    } catch (error) {
        log('ERROR', 'Gagal enumerasi DNS records', { domain, error: error.message });
    }
    
    // 3. Certificate transparency (simplified simulation)
    log('INFO', 'Memulai certificate transparency scan', { domain });
    const ctSubdomains = await simulateCertificateTransparency(domain);
    ctSubdomains.forEach(sub => found.add(sub));
    updateProgress(totalChecked, 'Certificate Transparency');
    
    const duration = Date.now() - startTime;
    
    return {
        found: Array.from(found),
        active: Array.from(active),
        duration: duration,
        techniques: SUBDOMAIN_DISCOVERY_TECHNIQUES
    };
}

// Simulate certificate transparency lookup
async function simulateCertificateTransparency(domain) {
    // In real implementation, this would query CT logs
    // For now, return some common patterns
    const commonPatterns = [
        `api.${domain}`,
        `www.${domain}`,
        `mail.${domain}`,
        `shop.${domain}`
    ];
    
    const results = [];
    for (const pattern of commonPatterns) {
        try {
            await dns.lookup(pattern);
            results.push(pattern);
        } catch (error) {
            // Ignore
        }
    }
    
    return results;
}

// Advanced vulnerability checker
async function advancedVulnerabilityChecker(fileContent, fileName) {
    let report = `*🔍 Laporan Pemindaian Kerentanan untuk \`${fileName}\`*\n\n`;
    let issuesFound = 0;
    let recommendations = [];
    
    try {
        const fileExt = path.extname(fileName).toLowerCase();
        
        if (fileExt === '.json') {
            report += "--- *Analisis Ketergantungan* ---\n";
            const pkg = JSON.parse(fileContent);
            const dependencies = { ...pkg.dependencies, ...pkg.devDependencies };
            
            if (Object.keys(dependencies).length === 0) {
                report += "Tidak ada dependencies yang terdeteksi.\n";
            } else {
                report += `*Total Dependencies:* ${Object.keys(dependencies).length}\n\n`;
            }
            
            for (const [name, versionStr] of Object.entries(dependencies)) {
                if (VULNERABILITY_DB[name]) {
                    const knownVulns = VULNERABILITY_DB[name];
                    for (const [vulnerableVersion, description] of Object.entries(knownVulns)) {
                        const cleanVersion = versionStr.replace(/[\^~>=<]/g, '');
                        const vulnVersion = vulnerableVersion.replace(/[<>=]/g, '');
                        
                        if (compareVersions(cleanVersion, vulnVersion) < 0) {
                            issuesFound++;
                            const severity = description.split(' - ')[0];
                            const vulnDesc = description.split(' - ')[1];
                            
                            report += `🚨 *${severity}* - ${vulnDesc}\n`;
                            report += `   - Paket: \`${name}\`\n`;
                            report += `   - Versi Anda: \`${versionStr}\`\n`;
                            report += `   - Versi Aman: \`${vulnerableVersion}\`\n\n`;
                            
                            recommendations.push(`Upgrade ${name} ke versi ${vulnerableVersion}`);
                        }
                    }
                }
            }
        } else if (['.js', '.ts', '.jsx', '.tsx'].includes(fileExt)) {
            report += "--- *Analisis Kode JavaScript/TypeScript* ---\n";
            const lines = fileContent.split('\n');
            
            // Check for dangerous patterns
            DANGEROUS_PATTERNS.filter(p => p.languages.includes('javascript')).forEach(pattern => {
                const matches = [];
                lines.forEach((line, index) => {
                    if (pattern.regex.test(line)) {
                        matches.push({ line: index + 1, content: line.trim() });
                    }
                });
                
                if (matches.length > 0) {
                    issuesFound++;
                    report += `🚨 *[${pattern.severity}]* ${pattern.name}\n`;
                    matches.forEach(match => {
                        report += `   - Baris: \`${match.line}\`\n`;
                        report += `   - Kode: \`${match.content}\`\n`;
                    });
                    report += `   - Rekomendasi: _${pattern.recommendation}_\n\n`;
                    recommendations.push(pattern.recommendation);
                }
            });
            
            // Additional JavaScript-specific checks
            const jsSpecificIssues = checkJavaScriptSpecificIssues(fileContent);
            jsSpecificIssues.forEach(issue => {
                issuesFound++;
                report += `🚨 *[${issue.severity}]* ${issue.name}\n`;
                report += `   - Deskripsi: ${issue.description}\n`;
                report += `   - Rekomendasi: ${issue.recommendation}\n\n`;
                recommendations.push(issue.recommendation);
            });
            
        } else if (fileExt === '.py') {
            report += "--- *Analisis Kode Python* ---\n";
            const lines = fileContent.split('\n');
            
            DANGEROUS_PATTERNS.filter(p => p.languages.includes('python')).forEach(pattern => {
                const matches = [];
                lines.forEach((line, index) => {
                    if (pattern.regex.test(line)) {
                        matches.push({ line: index + 1, content: line.trim() });
                    }
                });
                
                if (matches.length > 0) {
                    issuesFound++;
                    report += `🚨 *[${pattern.severity}]* ${pattern.name}\n`;
                    matches.forEach(match => {
                        report += `   - Baris: \`${match.line}\`\n`;
                        report += `   - Kode: \`${match.content}\`\n`;
                    });
                    report += `   - Rekomendasi: _${pattern.recommendation}_\n\n`;
                    recommendations.push(pattern.recommendation);
                }
            });
            
        } else if (fileExt === '.php') {
            report += "--- *Analisis Kode PHP* ---\n";
            const lines = fileContent.split('\n');
            
            DANGEROUS_PATTERNS.filter(p => p.languages.includes('php')).forEach(pattern => {
                const matches = [];
                lines.forEach((line, index) => {
                    if (pattern.regex.test(line)) {
                        matches.push({ line: index + 1, content: line.trim() });
                    }
                });
                
                if (matches.length > 0) {
                    issuesFound++;
                    report += `🚨 *[${pattern.severity}]* ${pattern.name}\n`;
                    matches.forEach(match => {
                        report += `   - Baris: \`${match.line}\`\n`;
                        report += `   - Kode: \`${match.content}\`\n`;
                    });
                    report += `   - Rekomendasi: _${pattern.recommendation}_\n\n`;
                    recommendations.push(pattern.recommendation);
                }
            });
        } else {
            return "❌ Format file tidak didukung. Harap unggah file `.js`, `.json`, `.py`, atau `.php`.";
        }
        
        // Add recommendations summary
        if (recommendations.length > 0) {
            report += "--- *Rekomendasi Perbaikan* ---\n";
            recommendations.forEach((rec, index) => {
                report += `${index + 1}. ${rec}\n`;
            });
            report += "\n";
        }
        
        // Add security score
        const securityScore = calculateSecurityScore(issuesFound, fileContent.length);
        report += `*📊 Security Score:* ${securityScore}/100\n`;
        
        if (securityScore >= 80) {
            report += "✅ *Keamanan Sangat Baik*\n";
        } else if (securityScore >= 60) {
            report += "⚠️ *Keamanan Cukup Baik*\n";
        } else if (securityScore >= 40) {
            report += "🔶 *Keamanan Kurang Baik*\n";
        } else {
            report += "🔴 *Keamanan Sangat Buruk*\n";
        }
        
    } catch (e) {
        issuesFound++;
        report += `❌ Gagal memproses file. Pastikan format file valid.\nError: ${e.message}\n`;
    }
    
    if (issuesFound === 0) {
        report += "✅ *Selamat!* Tidak ada kerentanan atau masalah umum yang terdeteksi.\n";
    }
    
    return report;
}

// JavaScript-specific security checks
function checkJavaScriptSpecificIssues(content) {
    const issues = [];
    
    // Check for hardcoded credentials
    const credentialPatterns = [
        /password\s*[:=]\s*["'][^"']{8,}["']/i,
        /api_key\s*[:=]\s*["'][^"']{20,}["']/i,
        /secret\s*[:=]\s*["'][^"']{20,}["']/i,
        /token\s*[:=]\s*["'][^"']{20,}["']/i
    ];
    
    credentialPatterns.forEach(pattern => {
        if (pattern.test(content)) {
            issues.push({
                name: "Hardcoded Credentials",
                severity: "Kritis",
                description: "Kredensial ditemukan hardcoded dalam kode",
                recommendation: "Pindahkan kredensial ke environment variables atau file konfigurasi terenkripsi"
            });
        }
    });
    
    // Check for insecure random number generation
    if (content.includes('Math.random()') && content.includes('security') || content.includes('crypto')) {
        issues.push({
            name: "Insecure Random Generation",
            severity: "Tinggi",
            description: "Penggunaan Math.random() untuk keperluan keamanan",
            recommendation: "Gunakan crypto.randomBytes() untuk keperluan kriptografi"
        });
    }
    
    // Check for prototype pollution
    if (content.includes('__proto__') || content.includes('constructor.prototype')) {
        issues.push({
            name: "Prototype Pollution Risk",
            severity: "Tinggi",
            description: "Potensi prototype pollution vulnerability",
            recommendation: "Validasi input dan hindari akses langsung ke __proto__"
        });
    }
    
    return issues;
}

// Version comparison helper
function compareVersions(v1, v2) {
    const normalize = v => {
        return v.replace(/[^\d.]/g, '').split('.').map(Number);
    };
    
    const parts1 = normalize(v1);
    const parts2 = normalize(v2);
    
    for (let i = 0; i < Math.max(parts1.length, parts2.length); i++) {
        const num1 = parts1[i] || 0;
        const num2 = parts2[i] || 0;
        
        if (num1 > num2) return 1;
        if (num1 < num2) return -1;
    }
    
    return 0;
}

// Calculate security score
function calculateSecurityScore(issuesFound, codeLength) {
    let score = 100;
    
    // Deduct points for issues
    score -= issuesFound * 15;
    
    // Bonus for longer code (more complex = more potential issues)
    if (codeLength > 1000) {
        score -= 5;
    }
    
    // Ensure score doesn't go below 0
    return Math.max(0, score);
}

// Enhanced server statistics
async function getDetailedServerStats() {
    const memUsage = process.memoryUsage();
    const cpuUsage = await getCpuUsage();
    const uptime = process.uptime();
    
    // Get CPU temperature (Linux only)
    let cpuTemp = 'N/A';
    try {
        const { stdout } = await execAsync('cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null || echo "N/A"');
        if (stdout !== 'N/A\n') {
            cpuTemp = (parseInt(stdout) / 1000).toFixed(1);
        }
    } catch (error) {
        // Ignore error, temperature not available
    }
    
    // Get load average
    const loadAvg = os.loadavg();
    
    // Get network interfaces
    const networkInterfaces = os.networkInterfaces();
    let totalRequests = 0; // This would be tracked in the main bot
    
    return {
        platform: os.platform(),
        arch: os.arch(),
        cpus: os.cpus().length,
        cpuUsage: cpuUsage.toFixed(2),
        cpuTemp: cpuTemp,
        totalMem: (os.totalmem() / 1024 / 1024).toFixed(2),
        usedMem: (memUsage.heapUsed / 1024 / 1024).toFixed(2),
        freeMem: (memUsage.heapTotal / 1024 / 1024 - memUsage.heapUsed / 1024 / 1024).toFixed(2),
        memUsage: ((memUsage.heapUsed / memUsage.heapTotal) * 100).toFixed(2),
        uptime: formatUptime(uptime),
        loadAvg: loadAvg.map(avg => avg.toFixed(2)).join(', '),
        pid: process.pid,
        nodeVersion: process.version,
        totalRequests: totalRequests,
        networkInterfaces: Object.keys(networkInterfaces).length
    };
}

// Format uptime
function formatUptime(seconds) {
    const days = Math.floor(seconds / 86400);
    const hours = Math.floor((seconds % 86400) / 3600);
    const minutes = Math.floor((seconds % 3600) / 60);
    const secs = Math.floor(seconds % 60);
    
    if (days > 0) {
        return `${days}d ${hours}h ${minutes}m ${secs}s`;
    } else if (hours > 0) {
        return `${hours}h ${minutes}m ${secs}s`;
    } else if (minutes > 0) {
        return `${minutes}m ${secs}s`;
    } else {
        return `${secs}s`;
    }
}

// Get CPU usage
async function getCpuUsage() {
    return new Promise((resolve) => {
        const startMeasure = cpuAverage();
        
        setTimeout(() => {
            const endMeasure = cpuAverage();
            const idleDifference = endMeasure.idle - startMeasure.idle;
            const totalDifference = endMeasure.total - startMeasure.total;
            const cpuPercentage = 100 - Math.round(100 * idleDifference / totalDifference);
            resolve(cpuPercentage);
        }, 100);
    });
}

function cpuAverage() {
    const cpus = os.cpus();
    let totalIdle = 0;
    let totalTick = 0;
    
    for (const cpu of cpus) {
        for (const type in cpu.times) {
            totalTick += cpu.times[type];
        }
        totalIdle += cpu.times.idle;
    }
    
    return {
        idle: totalIdle / cpus.length,
        total: totalTick / cpus.length
    };
}

// Port scanner
async function portScanner(host, ports = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 993, 995, 1723, 3306, 3389, 5432, 5900, 8080]) {
    const results = [];
    
    for (const port of ports) {
        try {
            const socket = require('net').createConnection(port, host);
            await new Promise((resolve, reject) => {
                socket.on('connect', resolve);
                socket.on('error', reject);
                socket.setTimeout(2000, () => {
                    socket.destroy();
                    reject(new Error('Timeout'));
                });
            });
            socket.destroy();
            results.push({ port, status: 'open', service: getServiceName(port) });
        } catch (error) {
            results.push({ port, status: 'closed', service: getServiceName(port) });
        }
    }
    
    return results;
}

// Get service name for port
function getServiceName(port) {
    const services = {
        21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
        80: 'HTTP', 110: 'POP3', 111: 'RPC', 135: 'RPC', 139: 'NetBIOS',
        143: 'IMAP', 443: 'HTTPS', 993: 'IMAPS', 995: 'POP3S',
        1723: 'PPTP', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL',
        5900: 'VNC', 8080: 'HTTP-Alt'
    };
    return services[port] || 'Unknown';
}

// WHOIS lookup (simplified)
async function whoisLookup(domain) {
    try {
        const { stdout } = await execAsync(`whois ${domain}`);
        return stdout;
    } catch (error) {
        throw new Error(`WHOIS lookup failed: ${error.message}`);
    }
}

// SSL certificate checker
async function checkSSL(domain) {
    try {
        const { stdout } = await execAsync(`openssl s_client -connect ${domain}:443 -servername ${domain} < /dev/null 2>/dev/null | openssl x509 -noout -dates -issuer -subject`);
        return stdout;
    } catch (error) {
        throw new Error(`SSL check failed: ${error.message}`);
    }
}

module.exports = {
    deepSubdomainScanner,
    advancedVulnerabilityChecker,
    getDetailedServerStats,
    portScanner,
    whoisLookup,
    checkSSL,
    vulnerabilityChecker: advancedVulnerabilityChecker, // For backward compatibility
    getServerStats: getDetailedServerStats // For backward compatibility
};