// system.js - File Utama Bot
const { Telegraf, Markup, session } = require('telegraf');
const axios = require('axios');
const fs = require('fs');
const path = require('path');
const os = require('os');
const dns = require('dns').promises;
const { exec } = require('child_process');
const { promisify } = require('util');
const execAsync = promisify(exec);

const { log } = require('./logger');
const tools = require('./tools');
const obfuscateCode = require('./XbibzEnc');
const decryptcodev2 = require('./XbibzDec');

const TOKEN = process.env.TELEGRAM_BOT_TOKEN || '7808004558:AAFN7SCMJAu_BkUQt3mIFckOcT9BQxKxr5k';
const OWNER_ID = '7377733784';
const DB_FILE = path.join(__dirname, 'database.json');

// Database structure yang lebih kompleks
let db = {
    owners: [OWNER_ID],
    premiumUsers: [OWNER_ID],
    allUsers: {},
    groupSettings: {},
    channelSettings: {},
    reports: [],
    vulnerabilityCache: {},
    subdomainCache: {},
    serverStats: {},
    userSessions: {},
    bannedUsers: [],
    whitelistedDomains: [],
    securitySettings: {
        maxRequestsPerMinute: 30,
        maxFileSize: 50 * 1024 * 1024, // 50MB
        allowedFileTypes: ['.js', '.json', '.txt', '.py', '.php'],
        enableRateLimit: true
    }
};

// Rate limiting
const rateLimits = new Map();

function checkRateLimit(userId) {
    if (!db.securitySettings.enableRateLimit) return true;
    
    const now = Date.now();
    const userLimit = rateLimits.get(userId) || { count: 0, resetTime: now + 60000 };
    
    if (now > userLimit.resetTime) {
        userLimit.count = 1;
        userLimit.resetTime = now + 60000;
    } else {
        userLimit.count++;
    }
    
    rateLimits.set(userId, userLimit);
    return userLimit.count <= db.securitySettings.maxRequestsPerMinute;
}

// Enhanced database functions
function loadDatabase() {
    try {
        if (fs.existsSync(DB_FILE)) {
            const data = fs.readFileSync(DB_FILE, 'utf-8');
            const loadedDb = JSON.parse(data);
            db = { ...db, ...loadedDb };
            log('SUCCESS', 'Database berhasil dimuat.', { 
                users: Object.keys(db.allUsers).length,
                groups: Object.keys(db.groupSettings).length,
                channels: Object.keys(db.channelSettings).length
            });
        } else {
            saveDatabase();
            log('INFO', 'Membuat file database baru.');
        }
    } catch (error) {
        log('ERROR', 'Gagal memuat database!', { error: error.message });
    }
}

function saveDatabase() {
    try {
        fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
        log('INFO', 'Database berhasil disimpan.');
    } catch (error) {
        log('ERROR', 'Gagal menyimpan database!', { error: error.message });
    }
}

// Initialize bot with enhanced settings
const bot = new Telegraf(TOKEN, {
    handlerTimeout: 30000,
    channelMode: true
});

bot.use(session({
    defaultSession: () => ({
        action: null,
        data: {},
        startTime: Date.now()
    })
}));

// Enhanced permission checks
const isOwner = (userId) => db.owners.includes(userId?.toString());
const isPremium = (userId) => db.premiumUsers.includes(userId?.toString());
const isAdmin = async (ctx, userId) => {
    if (ctx.chat.type === 'private') return false;
    try {
        const member = await ctx.getChatMember(userId);
        return ['administrator', 'creator'].includes(member.status);
    } catch (e) {
        log('ERROR', `Gagal mengecek status admin`, { chatId: ctx.chat.id, userId, error: e.message });
        return false;
    }
};

const isChannelAdmin = async (ctx, userId) => {
    if (ctx.chat.type !== 'channel') return false;
    try {
        const member = await ctx.getChatMember(userId);
        return ['administrator', 'creator'].includes(member.status);
    } catch (e) {
        log('ERROR', `Gagal mengecek status admin channel`, { chatId: ctx.chat.id, userId, error: e.message });
        return false;
    }
};

// Enhanced middleware with comprehensive logging
bot.use(async (ctx, next) => {
    try {
        const userId = ctx.from?.id.toString();
        const chatId = ctx.chat?.id.toString();
        
        // Rate limiting check
        if (userId && !checkRateLimit(userId)) {
            await ctx.reply('❌ Terlalu banyak permintaan! Silakan coba lagi dalam 1 menit.');
            return;
        }
        
        // User tracking
        if (userId && !db.allUsers[userId]) {
            db.allUsers[userId] = {
                id: userId,
                username: ctx.from.username,
                firstSeen: new Date().toISOString(),
                lastSeen: new Date().toISOString(),
                commandCount: 0,
                isBanned: false,
                warnings: 0
            };
            saveDatabase();
            log('INFO', `User baru terdeteksi`, { userId, username: ctx.from.username });
        } else if (userId) {
            db.allUsers[userId].lastSeen = new Date().toISOString();
            db.allUsers[userId].commandCount++;
        }
        
        // Enhanced command logging
        if (ctx.message?.text) {
            const commandData = {
                userId,
                username: ctx.from.username,
                chatId,
                chatType: ctx.chat.type,
                command: ctx.message.text,
                timestamp: new Date().toISOString()
            };
            
            log('CMD', `Pesan diterima: ${ctx.message.text}`, commandData);
            
            // Security check for suspicious patterns
            const suspiciousPatterns = [
                /(?i)(hack|crack|exploit|vulnerability)/,
                /(?i)(password|token|key|secret)/,
                /(?i)(admin|root|sudo)/
            ];
            
            const isSuspicious = suspiciousPatterns.some(pattern => pattern.test(ctx.message.text));
            if (isSuspicious && !isOwner(userId)) {
                log('GUARD', 'Pesan mencurigakan terdeteksi', commandData);
                db.allUsers[userId].warnings++;
                saveDatabase();
                
                if (db.allUsers[userId].warnings >= 3) {
                    db.bannedUsers.push(userId);
                    db.allUsers[userId].isBanned = true;
                    saveDatabase();
                    await ctx.reply('❌ Akun Anda telah dibanned karena aktivitas mencurigakan.');
                    return;
                }
            }
        }
        
        // Session management
        if (ctx.session) {
            ctx.session.lastActivity = Date.now();
        }
        
    } catch (e) {
        log('ERROR', 'Error di middleware', { error: e.message, stack: e.stack });
    }
    
    return next();
});

// Enhanced start command with dynamic content
bot.start(async (ctx) => {
    const userId = ctx.from.id.toString();
    
    // Dynamic welcome video (could be rotated)
    const videoUrls = [
        'https://files.catbox.moe/p1n19r.mp4',
        'https://files.catbox.moe/example2.mp4'
    ];
    const videoUrl = videoUrls[Math.floor(Math.random() * videoUrls.length)];
    
    const userStats = db.allUsers[userId] || {};
    const isUserPremium = isPremium(userId);
    const isUserOwner = isOwner(userId);
    
    const caption = `✨ *Selamat Datang di XbibzDev Multi-Tool Bot (v5.0 Ultimate)*
    
Bot ini telah dibangun ulang sepenuhnya dengan fitur-fitur canggih dan keamanan maksimal.

*Status Anda:*
${isUserOwner ? '👑 Owner' : isUserPremium ? '⭐ Premium' : '👤 User'}
*Total Perintah:* ${userStats.commandCount || 0}
*Bergabung:* ${userStats.firstSeen ? new Date(userStats.firstSeen).toLocaleDateString('id-ID') : 'Baru'}

Ketik /help untuk daftar lengkap perintah.`;

    try {
        await ctx.replyWithVideo(videoUrl, {
            caption,
            parse_mode: 'Markdown',
            ...Markup.inlineKeyboard([
                [Markup.button.callback('🔒 Enkripsi JS', 'encrypt_js'), Markup.button.callback('🔓 Dekripsi JS', 'decrypt_js')],
                [Markup.button.callback('🔍 Cek Kerentanan', 'check_vuln'), Markup.button.callback('🌐 Pindai Subdomain', 'scan_subdomain')],
                [Markup.button.callback('📊 Status Server', 'server_status'), Markup.button.callback('🛡️ Guard Menu', 'guard_menu')],
                [Markup.button.callback('📝 Laporkan Masalah', 'report_issue'), Markup.button.callback('ℹ️ Cek ID Saya', 'check_my_id')]
            ])
        });
    } catch (error) {
        log('ERROR', 'Gagal mengirim video start', { error: error.message });
        await ctx.reply(caption, { parse_mode: 'Markdown' });
    }
});

// Enhanced help command with categories
bot.help((ctx) => {
    const isUserPremium = isPremium(ctx.from.id);
    const isUserOwner = isOwner(ctx.from.id);
    
    let helpText = `*📚 Daftar Perintah XbibzDev Bot (v5.0)*\n\n`;
    
    // Basic commands
    helpText += `*🔧 DASAR*\n`;
    helpText += `/start - Menampilkan menu utama\n`;
    helpText += `/myid - Menampilkan ID user & chat Anda\n`;
    helpText += `/ping - Mengecek kecepatan respon bot\n`;
    helpText += `/report [pesan] - Mengirim laporan/masukan ke Owner\n\n`;
    
    // Tools
    helpText += `*🛠️ ALAT*\n`;
    helpText += `/subdomain [domain.com] - Memindai subdomain (deep scan)\n`;
    helpText += `/vulnscan - Memindai kerentanan file\n`;
    helpText += `/portscan [host] - Memindai port terbuka\n`;
    helpText += `/whois [domain] - Informasi domain\n\n`;
    
    // Security
    helpText += `*🔒 KEAMANAN*\n`;
    helpText += `/encrypt - Enkripsi file JavaScript\n`;
    helpText += `/decrypt - Dekripsi file JavaScript\n`;
    helpText += `/hash [text] - Generate hash text\n`;
    helpText += `/checkssl [domain] - Cek SSL certificate\n\n`;
    
    // Group Management
    helpText += `*👥 MANAJEMEN GRUP*\n`;
    helpText += `/guard on|off - Mengaktifkan/menonaktifkan penjaga grup\n`;
    helpText += `/antispam on|off - Anti-spam protection\n`;
    helpText += `/antilink on|off - Anti-link protection\n`;
    helpText += `/setwelcome [pesan] - Atur pesan selamat datang\n`;
    helpText += `/setrules [rules] - Atur rules grup\n\n`;
    
    // Channel Management
    helpText += `*📢 MANAJEMEN CHANNEL*\n`;
    helpText += `/channelguard on|off - Mengaktifkan penjaga channel\n`;
    helpText += `/channelantispam on|off - Anti-spam channel\n`;
    helpText += `/channelwelcome [pesan] - Atur pesan selamat datang channel\n\n`;
    
    // Premium features
    if (isUserPremium || isUserOwner) {
        helpText += `*⭐ PREMIUM*\n`;
        helpText += `/deepscan [domain] - Deep subdomain scan\n`;
        helpText += `/advancedvuln - Advanced vulnerability scan\n`;
        helpText += `/serveropt - Server optimization\n`;
        helpText += `/backup - Backup database\n\n`;
    }
    
    // Owner commands
    if (isUserOwner) {
        helpText += `*👑 OWNER*\n`;
        helpText += `/server - Menampilkan status server bot\n`;
        helpText += `/stats - Menampilkan statistik pengguna\n`;
        helpText += `/broadcast [pesan] - Kirim pesan ke semua pengguna\n`;
        helpText += `/addprem [id] | /delprem [id] - Kelola premium users\n`;
        helpText += `/addown [id] | /delown [id] - Kelola owners\n`;
        helpText += `/ban [id] | /unban [id] - Ban/unban users\n`;
        helpText += `/listprem | /listown | /listusers | /listbanned\n`;
        helpText += `/clearcache - Clear cache\n`;
        helpText += `/restart - Restart bot\n`;
        helpText += `/update - Update bot\n`;
    }
    
    ctx.replyWithMarkdown(helpText);
});

// Enhanced ID check
bot.command('myid', (ctx) => {
    const userId = ctx.from.id;
    const chatId = ctx.chat.id;
    const isUserPremium = isPremium(userId);
    const isUserOwner = isOwner(userId);
    
    const userInfo = db.allUsers[userId.toString()] || {};
    
    const idInfo = `*ℹ️ Informasi Lengkap Anda:*\n\n` +
        `*User ID:* \`${userId}\`\n` +
        `*Chat ID:* \`${chatId}\`\n` +
        `*Username:* @${ctx.from.username || 'N/A'}\n` +
        `*First Name:* ${ctx.from.first_name}\n` +
        `*Last Name:* ${ctx.from.last_name || 'N/A'}\n` +
        `*Status:* ${isUserOwner ? '👑 Owner' : isUserPremium ? '⭐ Premium' : '👤 User'}\n` +
        `*Total Commands:* ${userInfo.commandCount || 0}\n` +
        `*Warnings:* ${userInfo.warnings || 0}\n` +
        `*Join Date:* ${userInfo.firstSeen ? new Date(userInfo.firstSeen).toLocaleString('id-ID') : 'N/A'}\n` +
        `*Last Seen:* ${userInfo.lastSeen ? new Date(userInfo.lastSeen).toLocaleString('id-ID') : 'N/A'}`;
    
    ctx.replyWithMarkdown(idInfo);
});

bot.action('check_my_id', (ctx) => {
    ctx.answerCbQuery();
    ctx.replyWithMarkdown(`*ℹ️ Informasi ID Anda:*\n\n- User ID: \`${ctx.from.id}\`\n- Chat ID: \`${ctx.chat.id}\``);
});

// Enhanced ping with detailed information
bot.command('ping', async (ctx) => {
    const start = Date.now();
    try {
        const msg = await ctx.reply('🏓 Pinging...');
        const latency = Date.now() - start;
        
        // Get system information
        const memUsage = process.memoryUsage();
        const cpuUsage = await getCpuUsage();
        
        const pingInfo = `🏓 *Pong!* | Latency: *${latency} ms*\n\n` +
            `*💻 System Info:*\n` +
            `CPU Usage: ${cpuUsage}%\n` +
            `Memory Usage: ${(memUsage.heapUsed / 1024 / 1024).toFixed(2)} MB\n` +
            `Uptime: ${Math.floor(process.uptime())}s\n` +
            `Node.js: ${process.version}\n` +
            `Platform: ${os.platform()}`;
        
        await ctx.telegram.editMessageText(ctx.chat.id, msg.message_id, undefined, pingInfo, { parse_mode: 'Markdown' });
    } catch(e) { 
        log('ERROR', 'Ping command failed', { error: e.message });
    }
});

// Enhanced report system
bot.command('report', (ctx) => {
    const reportText = ctx.message.text.split(' ').slice(1).join(' ');
    if (!reportText) return ctx.reply('Gunakan format: /report [pesan laporan Anda]');
    
    const reportId = Date.now();
    const report = {
        id: reportId,
        userId: ctx.from.id,
        username: ctx.from.username,
        firstName: ctx.from.first_name,
        text: reportText,
        date: new Date().toISOString(),
        status: 'pending',
        chatId: ctx.chat.id,
        chatType: ctx.chat.type
    };
    
    db.reports.push(report);
    saveDatabase();
    
    const forwardMessage = `*🚨 Laporan Baru Diterima (ID: ${reportId})*\n\n` +
        `*Dari:* ${report.firstName} (@${report.username || 'N/A'})\n` +
        `*User ID:* \`${report.userId}\`\n` +
        `*Chat:* ${report.chatType} (${report.chatId})\n` +
        `*Pesan:* ${report.text}\n` +
        `*Waktu:* ${new Date(report.date).toLocaleString('id-ID')}`;
    
    bot.telegram.sendMessage(OWNER_ID, forwardMessage, { parse_mode: 'Markdown' }).catch(e => {
        log('ERROR', 'Gagal meneruskan laporan ke owner', { error: e.message });
    });
    
    ctx.reply('✅ Terima kasih! Laporan Anda telah berhasil dikirim ke Owner.\nID Laporan: `' + reportId + '`', { parse_mode: 'Markdown' });
});

bot.action('report_issue', (ctx) => {
    ctx.answerCbQuery();
    ctx.reply("Silakan ketik laporan Anda dengan format:\n`/report [pesan Anda]`", { parse_mode: 'Markdown' });
});

// Enhanced subdomain scanner with deep scan
bot.command('subdomain', async (ctx) => {
    const domain = ctx.message.text.split(' ')[1];
    if (!domain || !domain.includes('.')) return ctx.reply('Gunakan format: /subdomain [contohdomain.com]');
    
    let msg;
    try {
        msg = await ctx.replyWithMarkdown(`*🌐 Memulai deep scan subdomain untuk \`${domain}\`...*`);
        
        const scanResult = await tools.deepSubdomainScanner(domain, (progress) => {
            ctx.telegram.editMessageText(ctx.chat.id, msg.message_id, undefined, 
                `*🌐 Memindai \`${domain}\`...*\n${progress}`, 
                { parse_mode: 'Markdown' }
            ).catch(() => {});
        });
        
        const finalReport = `*✅ Deep Scan Selesai untuk \`${domain}\`*\n\n` +
            `*Statistik:*\n` +
            `- Total subdomain ditemukan: ${scanResult.found.length}\n` +
            `- Subdomain aktif: ${scanResult.active.length}\n` +
            `- Waktu scan: ${scanResult.duration}ms\n\n` +
            `*Subdomain Ditemukan:*\n\`\`\`\n${scanResult.found.join('\n') || 'Tidak ada yang ditemukan.'}\n\`\`\`\n\n` +
            `*Subdomain Aktif:*\n\`\`\`\n${scanResult.active.join('\n') || 'Tidak ada yang aktif.'}\n\`\`\``;
        
        await ctx.telegram.editMessageText(ctx.chat.id, msg.message_id, undefined, finalReport, { parse_mode: 'Markdown' });
        
    } catch (error) {
        log('ERROR', 'Subdomain scanner gagal', { error: error.message });
        if(msg) await ctx.telegram.editMessageText(ctx.chat.id, msg.message_id, undefined, 
            `❌ Terjadi kesalahan saat memindai \`${domain}\`.\nError: ${error.message}`, 
            { parse_mode: 'Markdown' }
        );
    }
});

bot.action('scan_subdomain', (ctx) => {
    ctx.answerCbQuery();
    ctx.reply("Silakan ketik domain yang ingin dipindai:\n`/subdomain [contohdomain.com]`", { parse_mode: 'Markdown' });
});

// Enhanced vulnerability checker
const setupFileSession = (ctx, action) => {
    const userId = ctx.from.id.toString();
    ctx.session.action = action;
    ctx.session.startTime = Date.now();
    
    const prompts = {
        encrypt_js: '🔒 Silakan kirim file `.js` yang ingin dienkripsi.',
        decrypt_js: '🔓 Silakan kirim file `.js` yang ingin didekripsi.',
        check_vuln: '🔍 Silakan kirim file `.js`, `.json`, `.py`, atau `.php` untuk dipindai kerentanan.'
    };
    
    ctx.reply(prompts[action]);
};

bot.action(['encrypt_js', 'decrypt_js', 'check_vuln'], (ctx) => {
    ctx.answerCbQuery();
    setupFileSession(ctx, ctx.match[0]);
});

// Enhanced document handler
bot.on('document', async (ctx) => {
    const action = ctx.session?.action;
    if (!action) return;

    const userId = ctx.from.id.toString();
    
    // Permission checks
    if (action === 'encrypt_js' && !isOwner(userId) && !isPremium(userId)) {
        return ctx.reply('❌ Fitur ini hanya untuk Premium/Owner.');
    }
    if (action === 'decrypt_js' && !isOwner(userId)) {
        return ctx.reply('❌ Fitur ini hanya untuk Owner.');
    }
    
    const doc = ctx.message.document;
    
    // File size check
    if (doc.file_size > db.securitySettings.maxFileSize) {
        return ctx.reply(`❌ File terlalu besar! Maksimal ${db.securitySettings.maxFileSize / 1024 / 1024}MB`);
    }
    
    // File type check
    const fileExt = path.extname(doc.file_name).toLowerCase();
    if (!db.securitySettings.allowedFileTypes.includes(fileExt)) {
        return ctx.reply(`❌ Tipe file tidak diizinkan! Tipe yang diizinkan: ${db.securitySettings.allowedFileTypes.join(', ')}`);
    }
    
    const msg = await ctx.reply('⏳ Memproses file Anda...');

    try {
        const fileLink = await ctx.telegram.getFileLink(doc.file_id);
        const response = await axios.get(fileLink.href, { responseType: 'text', maxContentLength: db.securitySettings.maxFileSize });
        const fileContent = response.data;
        
        if (action === 'encrypt_js') {
            const result = obfuscateCode(fileContent);
            await ctx.replyWithDocument({ 
                source: Buffer.from(result), 
                filename: `encrypted_${doc.file_name}` 
            });
            log('SUCCESS', 'File berhasil dienkripsi', { userId, fileName: doc.file_name });
        } else if (action === 'decrypt_js') {
            const result = decryptcodev2(fileContent);
            await ctx.replyWithDocument({ 
                source: Buffer.from(result), 
                filename: `decrypted_${doc.file_name}` 
            });
            log('SUCCESS', 'File berhasil didekripsi', { userId, fileName: doc.file_name });
        } else if (action === 'check_vuln') {
            const result = await tools.advancedVulnerabilityChecker(fileContent, doc.file_name);
            await ctx.replyWithMarkdown(result);
            log('SUCCESS', 'Vulnerability scan selesai', { userId, fileName: doc.file_name });
        }
    } catch (error) {
        log('ERROR', 'Gagal memproses dokumen', { 
            userId, 
            action, 
            fileName: doc.file_name,
            error: error.message 
        });
        await ctx.reply('❌ Terjadi kesalahan fatal saat memproses file Anda.\nError: ' + error.message);
    } finally {
        await ctx.telegram.deleteMessage(ctx.chat.id, msg.message_id).catch(() => {});
        ctx.session.action = null;
    }
});

// Enhanced group guard system
const userSpamTracker = {};
const userLinkTracker = {};

bot.on('message', async (ctx, next) => {
    if (ctx.chat.type !== 'group' && ctx.chat.type !== 'supergroup') return next();

    const chatId = ctx.chat.id.toString();
    const settings = db.groupSettings[chatId];
    if (!settings || !settings.enabled) return next();

    const userId = ctx.from.id;
    if (await isAdmin(ctx, userId)) return next();

    const now = Date.now();
    const userKey = `${chatId}_${userId}`;

    // Anti-link protection
    if (settings.antiLink && ctx.message.text) {
        const linkRegex = /(https?:\/\/[^\s]+|www\.[^\s]+|[^\s]+\.[a-zA-Z]{2,})/g;
        const links = ctx.message.text.match(linkRegex);
        
        if (links) {
            // Check if domain is whitelisted
            const isWhitelisted = links.some(link => {
                const domain = link.replace(/^https?:\/\//, '').replace(/^www\./, '').split('/')[0];
                return db.whitelistedDomains.includes(domain);
            });
            
            if (!isWhitelisted) {
                try { 
                    await ctx.deleteMessage(); 
                    log('GUARD', 'Menghapus pesan link', { userId, chatId, links });
                    
                    // Warn user
                    if (!userLinkTracker[userKey]) userLinkTracker[userKey] = { count: 0, lastWarn: 0 };
                    userLinkTracker[userKey].count++;
                    userLinkTracker[userKey].lastWarn = now;
                    
                    if (userLinkTracker[userKey].count >= 3) {
                        // Kick user after 3 warnings
                        await ctx.kickChatMember(userId);
                        await ctx.reply(`👢 @${ctx.from.username || 'User'} telah dikeluarkan karena spam link.`);
                        log('GUARD', 'User dikeluarkan karena spam link', { userId, chatId });
                    } else {
                        await ctx.reply(`⚠️ Link tidak diizinkan! Peringatan ${userLinkTracker[userKey].count}/3`);
                    }
                } catch(e) {
                    log('ERROR', 'Gagal menghapus pesan link', { error: e.message });
                }
                return;
            }
        }
    }
    
    // Anti-spam protection
    if (settings.antiSpam) {
        if (!userSpamTracker[userKey]) userSpamTracker[userKey] = { messages: [], lastAction: 0 };
        
        userSpamTracker[userKey].messages.push(now);
        
        // Clean old messages (older than 10 seconds)
        userSpamTracker[userKey].messages = userSpamTracker[userKey].messages.filter(time => now - time < 10000);
        
        const messageCount = userSpamTracker[userKey].messages.length;
        
        if (messageCount >= 5) { // 5 messages in 10 seconds
            try { 
                await ctx.deleteMessage(); 
                log('GUARD', 'Menghapus pesan spam', { userId, chatId, messageCount });
                
                // Mute user for 5 minutes
                await ctx.restrictChatMember(userId, {
                    can_send_messages: false,
                    until_date: Math.floor(Date.now() / 1000) + 300
                });
                
                await ctx.reply(`🔇 @${ctx.from.username || 'User'} telah dimute selama 5 menit karena spam.`);
                userSpamTracker[userKey].lastAction = now;
                
            } catch(e) {
                log('ERROR', 'Gagal menangani spam', { error: e.message });
            }
            return;
        }
    }

    // Anti-flood protection
    if (settings.antiFlood) {
        if (!userSpamTracker[userKey]) userSpamTracker[userKey] = { floodCount: 0, lastMessage: 0 };
        
        if (now - userSpamTracker[userKey].lastMessage < 1000) { // Less than 1 second between messages
            userSpamTracker[userKey].floodCount++;
            
            if (userSpamTracker[userKey].floodCount >= 3) {
                try {
                    await ctx.deleteMessage();
                    await ctx.restrictChatMember(userId, {
                        can_send_messages: false,
                        until_date: Math.floor(Date.now() / 1000) + 600
                    });
                    
                    await ctx.reply(`🚫 @${ctx.from.username || 'User'} telah dimute selama 10 menit karena flood.`);
                    userSpamTracker[userKey].floodCount = 0;
                    
                } catch(e) {
                    log('ERROR', 'Gagal menangani flood', { error: e.message });
                }
            }
        } else {
            userSpamTracker[userKey].floodCount = 0;
        }
        userSpamTracker[userKey].lastMessage = now;
    }

    return next();
});

// Enhanced welcome message
bot.on('new_chat_members', async (ctx) => {
    try {
        const settings = db.groupSettings[ctx.chat.id.toString()];
        if (settings && settings.enabled && settings.welcomeMessage) {
            for (const member of ctx.message.new_chat_members) {
                const message = settings.welcomeMessage
                    .replace(/{nama}/g, `[${member.first_name}](tg://user?id=${member.id})`)
                    .replace(/{username}/g, `@${member.username || 'N/A'}`)
                    .replace(/{id}/g, member.id)
                    .replace(/{group}/g, ctx.chat.title);
                
                await ctx.replyWithMarkdown(message);
                
                // Send rules if available
                if (settings.rules) {
                    await ctx.replyWithMarkdown(`*📜 Rules Grup:*\n${settings.rules}`);
                }
            }
        }
    } catch(e) { 
        log('ERROR', 'Gagal kirim pesan selamat datang', { error: e.message });
    }
});

// Enhanced guard command
bot.command('guard', async (ctx) => {
    if (ctx.chat.type === 'private') return ctx.reply('Perintah ini hanya untuk grup.');
    if (!(await isAdmin(ctx, ctx.from.id))) return ctx.reply('Perintah ini hanya untuk admin grup.');
    
    const me = await ctx.getChatMember(ctx.botInfo.id);
    const requiredPermissions = ['can_delete_messages', 'can_restrict_members'];
    const missingPermissions = requiredPermissions.filter(perm => !me[perm]);
    
    if (missingPermissions.length > 0) {
        return ctx.reply(`❌ Bot memerlukan izin: ${missingPermissions.join(', ')} untuk berfungsi sebagai penjaga.`);
    }

    const option = ctx.message.text.split(' ')[1];
    const chatId = ctx.chat.id.toString();
    
    if (!db.groupSettings[chatId]) {
        db.groupSettings[chatId] = {
            enabled: false,
            antiLink: true,
            antiSpam: true,
            antiFlood: true,
            welcomeMessage: null,
            rules: null,
            maxWarnings: 3
        };
    }
    
    if (option === 'on') {
        db.groupSettings[chatId].enabled = true;
        ctx.replyWithMarkdown('🛡️ *Penjaga Grup Diaktifkan!*\nBot akan memoderasi spam, link, dan flood dari non-admin.');
    } else if (option === 'off') {
        db.groupSettings[chatId].enabled = false;
        ctx.replyWithMarkdown('🛑 *Penjaga Grup Dinonaktifkan.*');
    } else {
        const status = db.groupSettings[chatId].enabled ? 'Aktif' : 'Nonaktif';
        const settings = db.groupSettings[chatId];
        const statusText = `*🛡️ Status Penjaga Grup: ${status}*\n\n` +
            `*Pengaturan:*\n` +
            `- Anti-Link: ${settings.antiLink ? '✅' : '❌'}\n` +
            `- Anti-Spam: ${settings.antiSpam ? '✅' : '❌'}\n` +
            `- Anti-Flood: ${settings.antiFlood ? '✅' : '❌'}\n` +
            `- Welcome Message: ${settings.welcomeMessage ? '✅' : '❌'}\n` +
            `- Rules: ${settings.rules ? '✅' : '❌'}\n\n` +
            `Gunakan: /guard on atau /guard off`;
        
        ctx.replyWithMarkdown(statusText);
    }
    saveDatabase();
});

// Additional guard commands
bot.command('antilink', async (ctx) => {
    if (ctx.chat.type === 'private') return ctx.reply('Perintah ini hanya untuk grup.');
    if (!(await isAdmin(ctx, ctx.from.id))) return ctx.reply('Perintah ini hanya untuk admin grup.');
    
    const option = ctx.message.text.split(' ')[1];
    const chatId = ctx.chat.id.toString();
    
    if (!db.groupSettings[chatId]) db.groupSettings[chatId] = { enabled: false };
    
    if (option === 'on') {
        db.groupSettings[chatId].antiLink = true;
        ctx.replyWithMarkdown('🔗 *Anti-Link Diaktifkan!*');
    } else if (option === 'off') {
        db.groupSettings[chatId].antiLink = false;
        ctx.replyWithMarkdown('🔗 *Anti-Link Dinonaktifkan.*');
    } else {
        ctx.reply('Gunakan: /antilink on atau /antilink off');
    }
    saveDatabase();
});

bot.command('antispam', async (ctx) => {
    if (ctx.chat.type === 'private') return ctx.reply('Perintah ini hanya untuk grup.');
    if (!(await isAdmin(ctx, ctx.from.id))) return ctx.reply('Perintah ini hanya untuk admin grup.');
    
    const option = ctx.message.text.split(' ')[1];
    const chatId = ctx.chat.id.toString();
    
    if (!db.groupSettings[chatId]) db.groupSettings[chatId] = { enabled: false };
    
    if (option === 'on') {
        db.groupSettings[chatId].antiSpam = true;
        ctx.replyWithMarkdown('🚫 *Anti-Spam Diaktifkan!*');
    } else if (option === 'off') {
        db.groupSettings[chatId].antiSpam = false;
        ctx.replyWithMarkdown('🚫 *Anti-Spam Dinonaktifkan.*');
    } else {
        ctx.reply('Gunakan: /antispam on atau /antispam off');
    }
    saveDatabase();
});

bot.command('setwelcome', async (ctx) => {
    if (ctx.chat.type === 'private') return ctx.reply('Perintah ini hanya untuk grup.');
    if (!(await isAdmin(ctx, ctx.from.id))) return ctx.reply('Perintah ini hanya untuk admin grup.');

    const message = ctx.message.text.split(' ').slice(1).join(' ');
    if (!message) return ctx.reply('Gunakan: /setwelcome [pesan]\nVariabel: {nama}, {username}, {id}, {group}');
    
    const chatId = ctx.chat.id.toString();
    if (!db.groupSettings[chatId]) db.groupSettings[chatId] = { enabled: false };
    db.groupSettings[chatId].welcomeMessage = message;
    saveDatabase();
    ctx.reply('✅ Pesan selamat datang berhasil diatur.');
});

bot.command('setrules', async (ctx) => {
    if (ctx.chat.type === 'private') return ctx.reply('Perintah ini hanya untuk grup.');
    if (!(await isAdmin(ctx, ctx.from.id))) return ctx.reply('Perintah ini hanya untuk admin grup.');

    const rules = ctx.message.text.split(' ').slice(1).join(' ');
    if (!rules) return ctx.reply('Gunakan: /setrules [aturan grup]');
    
    const chatId = ctx.chat.id.toString();
    if (!db.groupSettings[chatId]) db.groupSettings[chatId] = { enabled: false };
    db.groupSettings[chatId].rules = rules;
    saveDatabase();
    ctx.reply('✅ Rules grup berhasil diatur.');
});

// Channel guard system
bot.command('channelguard', async (ctx) => {
    if (ctx.chat.type !== 'channel') return ctx.reply('Perintah ini hanya untuk channel.');
    if (!(await isChannelAdmin(ctx, ctx.from.id))) return ctx.reply('Perintah ini hanya untuk admin channel.');
    
    const option = ctx.message.text.split(' ')[1];
    const chatId = ctx.chat.id.toString();
    
    if (!db.channelSettings[chatId]) {
        db.channelSettings[chatId] = {
            enabled: false,
            antiSpam: true,
            welcomeMessage: null,
            autoDelete: false
        };
    }
    
    if (option === 'on') {
        db.channelSettings[chatId].enabled = true;
        ctx.replyWithMarkdown('🛡️ *Penjaga Channel Diaktifkan!*');
    } else if (option === 'off') {
        db.channelSettings[chatId].enabled = false;
        ctx.replyWithMarkdown('🛑 *Penjaga Channel Dinonaktifkan.*');
    } else {
        ctx.reply('Gunakan: /channelguard on atau /channelguard off');
    }
    saveDatabase();
});

// Enhanced owner commands
const ownerCommand = (command, action) => {
    bot.command(command, async (ctx) => {
        if (!isOwner(ctx.from.id)) {
            await ctx.reply('❌ Perintah ini hanya untuk Owner.');
            return;
        }
        await action(ctx);
    });
};

ownerCommand('server', async (ctx) => {
    try {
        const serverInfo = await tools.getDetailedServerStats();
        const message = `*💻 Status Server Bot*\n\n` +
            `*🖥️ System:*\n` +
            `- Platform: ${serverInfo.platform}\n` +
            `- Architecture: ${serverInfo.arch}\n` +
            `- CPU Cores: ${serverInfo.cpus}\n` +
            `- CPU Usage: ${serverInfo.cpuUsage}%\n` +
            `- CPU Temperature: ${serverInfo.cpuTemp}°C\n\n` +
            `*💾 Memory:*\n` +
            `- Total: ${serverInfo.totalMem} MB\n` +
            `- Used: ${serverInfo.usedMem} MB (${serverInfo.memUsage}%)\n` +
            `- Free: ${serverInfo.freeMem} MB\n\n` +
            `*⚡ Performance:*\n` +
            `- Uptime: ${serverInfo.uptime}\n` +
            `- Load Average: ${serverInfo.loadAvg}\n` +
            `- Process ID: ${serverInfo.pid}\n` +
            `- Node.js Version: ${serverInfo.nodeVersion}\n\n` +
            `*🌐 Network:*\n` +
            `- Total Requests: ${serverInfo.totalRequests}\n` +
            `- Active Users: ${Object.keys(db.allUsers).length}\n` +
            `- Active Groups: ${Object.keys(db.groupSettings).length}\n` +
            `- Active Channels: ${Object.keys(db.channelSettings).length}`;
        
        await ctx.replyWithMarkdown(message);
    } catch (error) {
        log('ERROR', 'Gagal mendapatkan status server', { error: error.message });
        await ctx.reply('❌ Gagal mendapatkan status server.');
    }
});

ownerCommand('stats', async (ctx) => {
    const totalUsers = Object.keys(db.allUsers).length;
    const activeUsers = Object.values(db.allUsers).filter(user => 
        Date.now() - new Date(user.lastSeen).getTime() < 24 * 60 * 60 * 1000
    ).length;
    
    const stats = `*📊 Statistik Bot*\n\n` +
        `*👥 Users:*\n` +
        `- Total Users: ${totalUsers}\n` +
        `- Active Users (24h): ${activeUsers}\n` +
        `- Premium Users: ${db.premiumUsers.length}\n` +
        `- Owner: ${db.owners.length}\n` +
        `- Banned Users: ${db.bannedUsers.length}\n\n` +
        `*🏠 Groups:*\n` +
        `- Total Groups: ${Object.keys(db.groupSettings).length}\n` +
        `- Active Guards: ${Object.values(db.groupSettings).filter(g => g.enabled).length}\n\n` +
        `*📢 Channels:*\n` +
        `- Total Channels: ${Object.keys(db.channelSettings).length}\n` +
        `- Active Guards: ${Object.values(db.channelSettings).filter(c => c.enabled).length}\n\n` +
        `*📈 Activity:*\n` +
        `- Total Reports: ${db.reports.length}\n` +
        `- Pending Reports: ${db.reports.filter(r => r.status === 'pending').length}\n` +
        `- Cache Entries: ${Object.keys(db.vulnerabilityCache).length + Object.keys(db.subdomainCache).length}\n` +
        `- Whitelisted Domains: ${db.whitelistedDomains.length}`;
    
    await ctx.replyWithMarkdown(stats);
});

ownerCommand('broadcast', async (ctx) => {
    const message = ctx.message.text.split(' ').slice(1).join(' ');
    if (!message) return ctx.reply('Gunakan: /broadcast [pesan]');
    
    const users = Object.keys(db.allUsers);
    let success = 0;
    let failed = 0;
    
    const statusMsg = await ctx.reply(`📢 Mengirim broadcast ke ${users.length} users...`);
    
    for (const userId of users) {
        try {
            await bot.telegram.sendMessage(userId, `*📢 Broadcast dari Owner:*\n\n${message}`, { parse_mode: 'Markdown' });
            success++;
        } catch (error) {
            failed++;
            log('ERROR', 'Gagal mengirim broadcast', { userId, error: error.message });
        }
        
        // Update status every 10 users
        if ((success + failed) % 10 === 0) {
            await ctx.telegram.editMessageText(ctx.chat.id, statusMsg.message_id, undefined, 
                `📢 Mengirim broadcast... (${success + failed}/${users.length})\n✅ Success: ${success}\n❌ Failed: ${failed}`);
        }
    }
    
    await ctx.telegram.editMessageText(ctx.chat.id, statusMsg.message_id, undefined, 
        `✅ Broadcast Selesai!\n\n📊 Hasil:\n✅ Success: ${success}\n❌ Failed: ${failed}\n📨 Total: ${users.length}`);
});

ownerCommand('addprem', async (ctx) => {
    const userId = ctx.message.text.split(' ')[1];
    if (!userId) return ctx.reply('Gunakan: /addprem [user_id]');
    
    if (db.premiumUsers.includes(userId)) {
        return ctx.reply('User sudah premium!');
    }
    
    db.premiumUsers.push(userId);
    saveDatabase();
    
    try {
        await bot.telegram.sendMessage(userId, '🎉 Selamat! Anda telah diupgrade ke Premium User!');
        await ctx.reply(`✅ User ${userId} telah ditambahkan ke Premium.`);
    } catch (error) {
        log('ERROR', 'Gagal mengirim notifikasi premium', { userId, error: error.message });
        await ctx.reply(`✅ User ${userId} telah ditambahkan ke Premium, tapi gagal mengirim notifikasi.`);
    }
});

ownerCommand('delprem', async (ctx) => {
    const userId = ctx.message.text.split(' ')[1];
    if (!userId) return ctx.reply('Gunakan: /delprem [user_id]');
    
    const index = db.premiumUsers.indexOf(userId);
    if (index === -1) {
        return ctx.reply('User tidak ditemukan di daftar premium!');
    }
    
    db.premiumUsers.splice(index, 1);
    saveDatabase();
    
    try {
        await bot.telegram.sendMessage(userId, '💔 Masa premium Anda telah berakhir.');
        await ctx.reply(`✅ User ${userId} telah dihapus dari Premium.`);
    } catch (error) {
        log('ERROR', 'Gagal mengirim notifikasi hapus premium', { userId, error: error.message });
        await ctx.reply(`✅ User ${userId} telah dihapus dari Premium, tapi gagal mengirim notifikasi.`);
    }
});

ownerCommand('ban', async (ctx) => {
    const userId = ctx.message.text.split(' ')[1];
    if (!userId) return ctx.reply('Gunakan: /ban [user_id]');
    
    if (db.bannedUsers.includes(userId)) {
        return ctx.reply('User sudah dibanned!');
    }
    
    db.bannedUsers.push(userId);
    if (db.allUsers[userId]) {
        db.allUsers[userId].isBanned = true;
    }
    saveDatabase();
    
    await ctx.reply(`✅ User ${userId} telah dibanned.`);
});

ownerCommand('unban', async (ctx) => {
    const userId = ctx.message.text.split(' ')[1];
    if (!userId) return ctx.reply('Gunakan: /unban [user_id]');
    
    const index = db.bannedUsers.indexOf(userId);
    if (index === -1) {
        return ctx.reply('User tidak ditemukan di daftar banned!');
    }
    
    db.bannedUsers.splice(index, 1);
    if (db.allUsers[userId]) {
        db.allUsers[userId].isBanned = false;
    }
    saveDatabase();
    
    await ctx.reply(`✅ User ${userId} telah di-unbanned.`);
});

ownerCommand('clearcache', async (ctx) => {
    db.vulnerabilityCache = {};
    db.subdomainCache = {};
    saveDatabase();
    
    // Clear rate limits
    rateLimits.clear();
    
    await ctx.reply('✅ Cache telah dibersihkan.');
});

ownerCommand('restart', async (ctx) => {
    await ctx.reply('🔄 Bot sedang restart...');
    log('INFO', 'Bot direstart oleh owner');
    
    setTimeout(() => {
        process.exit(0);
    }, 2000);
});

// Additional utility functions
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

// Action handlers for inline buttons
bot.action('server_status', (ctx) => {
    ctx.answerCbQuery();
    ctx.reply('/server');
});

bot.action('guard_menu', (ctx) => {
    ctx.answerCbQuery();
    const guardMenu = `*🛡️ Guard Menu*\n\n` +
        `*Grup Commands:*\n` +
        `/guard on|off - Toggle guard\n` +
        `/antilink on|off - Anti link\n` +
        `/antispam on|off - Anti spam\n` +
        `/setwelcome [pesan] - Set welcome\n` +
        `/setrules [rules] - Set rules\n\n` +
        `*Channel Commands:*\n` +
        `/channelguard on|off - Toggle channel guard\n\n` +
        `*Admin Required!*`;
    
    ctx.replyWithMarkdown(guardMenu);
});

// Error handling
bot.catch((err, ctx) => {
    log('ERROR', 'Bot error occurred', { 
        error: err.message, 
        stack: err.stack,
        userId: ctx.from?.id,
        chatId: ctx.chat?.id
    });
    
    ctx.reply('❌ Terjadi kesalahan pada bot. Silakan coba lagi nanti.');
});

// Initialize and start bot
loadDatabase();
bot.launch().then(() => {
    log('SUCCESS', `Bot @${bot.botInfo.username} berhasil dimulai.`, {
        version: '5.0 Ultimate',
        platform: os.platform(),
        nodeVersion: process.version
    });
}).catch(err => {
    log('ERROR', 'Gagal memulai bot!', { error: err.message, stack: err.stack });
    process.exit(1);
});

// Graceful shutdown
process.once('SIGINT', () => {
    log('INFO', 'Bot shutdown (SIGINT)');
    saveDatabase();
    bot.stop('SIGINT');
});

process.once('SIGTERM', () => {
    log('INFO', 'Bot shutdown (SIGTERM)');
    saveDatabase();
    bot.stop('SIGTERM');
});

process.on('uncaughtException', (err) => {
    log('ERROR', 'Uncaught Exception', { error: err.message, stack: err.stack });
    saveDatabase();
    process.exit(1);
});

process.on('unhandledRejection', (reason, promise) => {
    log('ERROR', 'Unhandled Rejection', { reason: reason, promise: promise });
});