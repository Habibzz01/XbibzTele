// logger.js - Enhanced logging system with beautiful tables
const chalk = require('chalk');
const Table = require('cli-table3');
const path = require('path');
const fs = require('fs');

// Log levels with colors and icons
const LOG_LEVELS = {
    'INFO': { color: chalk.blue, icon: '🔵', label: 'INFO' },
    'SUCCESS': { color: chalk.green, icon: '✅', label: 'SUCCESS' },
    'ERROR': { color: chalk.red, icon: '❌', label: 'ERROR' },
    'CMD': { color: chalk.yellow, icon: '▶️', label: 'CMD' },
    'GUARD': { color: chalk.magenta, icon: '🛡️', label: 'GUARD' },
    'WARN': { color: hex('#FFA500'), icon: '⚠️', label: 'WARN' },
    'DEBUG': { color: chalk.gray, icon: '🔍', label: 'DEBUG' },
    'SECURITY': { color: hex('#FF1744'), icon: '🔒', label: 'SECURITY' },
    'PERFORMANCE': { color: hex('#00E676'), icon: '⚡', label: 'PERF' },
    'DATABASE': { color: hex('#7C4DFF'), icon: '💾', label: 'DB' },
    'NETWORK': { color: hex('#00BCD4'), icon: '🌐', label: 'NET' },
    'USER': { color: hex('#FF9800'), icon: '👤', label: 'USER' },
    'SYSTEM': { color: hex('#607D8B'), icon: '⚙️', label: 'SYSTEM' }
};

// Custom hex color function
function hex(hexColor) {
    return chalk.hex(hexColor);
}

// Create beautiful table
function createTable(title, content, type = 'default') {
    const terminalWidth = process.stdout.columns || 80;
    const tableWidth = Math.min(terminalWidth - 4, 100);
    
    const tableConfig = {
        head: [LOG_LEVELS[type]?.color?.bold(title) || chalk.bold(title)],
        colWidths: [tableWidth - 4],
        wordWrap: true,
        chars: {
            'top': '═',
            'top-mid': '╤',
            'top-left': '╔',
            'top-right': '╗',
            'bottom': '═',
            'bottom-mid': '╧',
            'bottom-left': '╚',
            'bottom-right': '╝',
            'left': '║',
            'left-mid': '╟',
            'mid': '─',
            'mid-mid': '┼',
            'right': '║',
            'right-mid': '╢',
            'middle': '│'
        }
    };
    
    const table = new Table(tableConfig);
    table.push([content]);
    return table.toString();
}

// Format details beautifully
function formatDetails(details) {
    if (!details || Object.keys(details).length === 0) return '';
    
    let formatted = '\n\n' + chalk.cyan.bold('─'.repeat(50)) + '\n';
    formatted += chalk.cyan.bold('📋 DETAILED INFORMATION') + '\n';
    formatted += chalk.cyan.bold('─'.repeat(50)) + '\n\n';
    
    const detailEntries = Object.entries(details).filter(([, value]) => 
        value !== undefined && value !== null && value !== ''
    );
    
    if (detailEntries.length === 0) return '';
    
    detailEntries.forEach(([key, value]) => {
        const formattedKey = chalk.yellow.bold(key.charAt(0).toUpperCase() + key.slice(1));
        let formattedValue = value;
        
        // Special formatting for different value types
        if (key === 'error' && value instanceof Error) {
            formattedValue = chalk.red(value.stack || value.message);
        } else if (key === 'error' && typeof value === 'string') {
            formattedValue = chalk.red(value);
        } else if (key === 'filePath') {
            formattedValue = chalk.green(path.basename(value));
        } else if (key === 'userId' || key === 'chatId') {
            formattedValue = chalk.magenta(value);
        } else if (key === 'username') {
            formattedValue = chalk.blue('@' + value);
        } else if (key === 'timestamp' || key.includes('Time') || key.includes('Date')) {
            formattedValue = chalk.cyan(new Date(value).toLocaleString('id-ID'));
        } else if (typeof value === 'object') {
            formattedValue = chalk.gray(JSON.stringify(value, null, 2));
        } else if (typeof value === 'number') {
            formattedValue = chalk.green(value.toString());
        } else if (typeof value === 'boolean') {
            formattedValue = value ? chalk.green('✅ True') : chalk.red('❌ False');
        } else {
            formattedValue = chalk.white(value);
        }
        
        formatted += `${formattedKey}: ${formattedValue}\n`;
    });
    
    return formatted;
}

// Main log function
function log(type, message, details = {}) {
    const timestamp = new Date().toLocaleString('id-ID', { 
        timeZone: 'Asia/Jakarta',
        hour12: false 
    });
    
    const logConfig = LOG_LEVELS[type.toUpperCase()] || LOG_LEVELS['LOG'];
    const color = logConfig.color;
    const icon = logConfig.icon;
    const label = logConfig.label;
    
    // Create log content
    let content = '';
    
    // Header with timestamp and status
    content += chalk.gray('⏰ ') + chalk.cyan.bold(`[${timestamp}]`) + '\n\n';
    content += color.bold('📊 Status: ') + color.bold(`${icon} ${label}`) + '\n';
    content += color.bold('💬 Pesan: ') + color(message) + '\n';
    
    // Add details if any
    content += formatDetails(details);
    
    // Add footer
    content += '\n' + chalk.gray('─'.repeat(50));
    
    // Create and display table
    const tableTitle = `${icon} XbibzDev Multi-Tool Bot Log - ${label}`;
    const tableContent = createTable(tableTitle, content, type.toUpperCase());
    
    console.log(tableContent);
    
    // Write to log file
    writeToFile(type, message, details, timestamp);
    
    // Special handling for errors
    if (type.toUpperCase() === 'ERROR') {
        console.error(chalk.red.bold('🚨 ERROR DETECTED!'));
        if (details.error) {
            console.error(chalk.red('Stack Trace:'), details.error.stack);
        }
    }
}

// Write logs to file
function writeToFile(type, message, details, timestamp) {
    const logDir = path.join(__dirname, 'logs');
    if (!fs.existsSync(logDir)) {
        fs.mkdirSync(logDir, { recursive: true });
    }
    
    const logFile = path.join(logDir, `${new Date().toISOString().split('T')[0]}.log`);
    const logEntry = {
        timestamp,
        type,
        message,
        details
    };
    
    try {
        fs.appendFileSync(logFile, JSON.stringify(logEntry) + '\n');
    } catch (error) {
        console.error('Failed to write to log file:', error);
    }
}

// Performance monitoring
class PerformanceMonitor {
    constructor() {
        this.timers = new Map();
        this.counters = new Map();
    }
    
    startTimer(name) {
        this.timers.set(name, process.hrtime());
    }
    
    endTimer(name) {
        const start = this.timers.get(name);
        if (!start) return null;
        
        const end = process.hrtime(start);
        const duration = (end[0] * 1000) + (end[1] / 1000000);
        
        this.timers.delete(name);
        return duration;
    }
    
    incrementCounter(name, value = 1) {
        const current = this.counters.get(name) || 0;
        this.counters.set(name, current + value);
    }
    
    getCounter(name) {
        return this.counters.get(name) || 0;
    }
    
    getStats() {
        return {
            timers: Object.fromEntries(this.timers),
            counters: Object.fromEntries(this.counters)
        };
    }
}

// Security logger
function securityLog(event, details = {}) {
    log('SECURITY', event, {
        ...details,
        severity: details.severity || 'medium',
        category: details.category || 'general',
        timestamp: new Date().toISOString()
    });
}

// Performance logger
function performanceLog(operation, duration, details = {}) {
    log('PERFORMANCE', `${operation} completed in ${duration}ms`, {
        ...details,
        duration: duration,
        operation: operation
    });
}

// Database logger
function databaseLog(operation, details = {}) {
    log('DATABASE', operation, {
        ...details,
        operation: operation
    });
}

// Network logger
function networkLog(request, details = {}) {
    log('NETWORK', request, {
        ...details,
        request: request
    });
}

// Export everything
module.exports = {
    log,
    PerformanceMonitor,
    securityLog,
    performanceLog,
    databaseLog,
    networkLog
};