#include "NullplaneBridge.h"

#include <QClipboard>
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QFontDatabase>
#include <QGuiApplication>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSet>
#include <QSettings>
#include <QStandardPaths>
#include <QTimer>
#include <QUrl>
#include <QVariantMap>

#include <algorithm>
#include <map>
#include <memory>

#ifdef Q_OS_UNIX
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#ifndef NULLPLANE_DESKTOP_VERSION
#define NULLPLANE_DESKTOP_VERSION "0.9.0"
#endif

namespace {

constexpr qint64 kMaxAuditReadBytes = 1024 * 1024;   // 1 MiB strict tail read cap
constexpr qsizetype kMaxAuditLineBytes = 64 * 1024;  // 64 KiB per-line JSON cap
constexpr int kMaxAuditTailEntries = 50;
constexpr qsizetype kMaxScanStdoutBytes = 4 * 1024 * 1024; // 4 MiB scan JSON cap
constexpr qsizetype kMaxSmallOutputBytes = 64 * 1024;      // 64 KiB cap for other child commands
constexpr int kProcessTimeoutMs = 15000;

constexpr const char *kSettingsOrg = "Nullplane";
constexpr const char *kSettingsApp = "NullplaneDesktop";
constexpr const char *kDemoReadOnlyToast = "Demo showcase mode (read-only).";

struct AgentDescriptor {
    const char *id;
    const char *displayName;
    const char *defaultHint;
};

constexpr AgentDescriptor kSupportedAgents[] = {
    {"claude-code", "Claude Code", "~/.claude.json"},
#ifdef Q_OS_MACOS
    {"claude-desktop", "Claude Desktop", "~/Library/Application Support/Claude/claude_desktop_config.json"},
#elif defined(Q_OS_WIN)
    {"claude-desktop", "Claude Desktop", "%APPDATA%\\Claude\\claude_desktop_config.json"},
#else
    {"claude-desktop", "Claude Desktop", "~/.config/Claude/claude_desktop_config.json"},
#endif
    {"codex", "Codex CLI", "~/.codex/config.toml"},
    {"openclaw", "OpenClaw", "~/.openclaw/openclaw.json"},
    {"vscode", "VS Code / Cline", ".vscode/mcp.json"},
    {"grok", "Grok Code", "~/.grok/config.toml"},
    {"grok-build", "Grok Build", "~/.grok/settings.json"},
    {"antigravity", "Antigravity", "~/.gemini/config/mcp_config.json"},
};

struct BoundedProcessCapture {
    QByteArray stdoutBuf;
    QByteArray stderrBuf;
    bool stdoutOverflow = false;
    bool stderrOverflow = false;
};

std::shared_ptr<BoundedProcessCapture> attachBoundedOutput(
    QProcess *proc,
    qsizetype maxStdoutBytes,
    qsizetype maxStderrBytes) {
    auto cap = std::make_shared<BoundedProcessCapture>();

    QObject::connect(proc, &QProcess::readyReadStandardOutput, proc, [proc, cap, maxStdoutBytes]() {
        const QByteArray chunk = proc->readAllStandardOutput();
        if (cap->stdoutOverflow || chunk.isEmpty()) {
            return;
        }
        if (cap->stdoutBuf.size() + chunk.size() > maxStdoutBytes) {
            cap->stdoutOverflow = true;
            if (proc->state() != QProcess::NotRunning) {
                proc->kill();
            }
            return;
        }
        cap->stdoutBuf.append(chunk);
    });

    QObject::connect(proc, &QProcess::readyReadStandardError, proc, [proc, cap, maxStderrBytes]() {
        const QByteArray chunk = proc->readAllStandardError();
        if (cap->stderrOverflow || chunk.isEmpty()) {
            return;
        }
        if (cap->stderrBuf.size() + chunk.size() > maxStderrBytes) {
            cap->stderrOverflow = true;
            if (proc->state() != QProcess::NotRunning) {
                proc->kill();
            }
            return;
        }
        cap->stderrBuf.append(chunk);
    });

    return cap;
}

void drainBoundedOutput(
    QProcess *proc,
    const std::shared_ptr<BoundedProcessCapture> &cap,
    qsizetype maxStdoutBytes,
    qsizetype maxStderrBytes) {
    const QByteArray remOut = proc->readAllStandardOutput();
    if (!cap->stdoutOverflow && !remOut.isEmpty()) {
        if (cap->stdoutBuf.size() + remOut.size() > maxStdoutBytes) {
            cap->stdoutOverflow = true;
        } else {
            cap->stdoutBuf.append(remOut);
        }
    }
    const QByteArray remErr = proc->readAllStandardError();
    if (!cap->stderrOverflow && !remErr.isEmpty()) {
        if (cap->stderrBuf.size() + remErr.size() > maxStderrBytes) {
            cap->stderrOverflow = true;
        } else {
            cap->stderrBuf.append(remErr);
        }
    }
}

void attachProcessTimeout(QProcess *proc, int timeoutMs) {
    auto *timer = new QTimer(proc);
    timer->setSingleShot(true);
    QObject::connect(timer, &QTimer::timeout, proc, [proc]() {
        if (proc->state() != QProcess::NotRunning) {
            proc->kill();
        }
    });
    QObject::connect(proc, &QProcess::finished, timer, &QTimer::stop);
    timer->start(timeoutMs);
}

QString sanitizeSingleLine(const QString &raw, int maxLen = 180) {
    static const QRegularExpression ansiRe(
        QStringLiteral("\\x1b(?:\\[[0-9;?]*[ -/]*[@-~]|\\][^\\x07\\x1b]*(?:\\x07|\\x1b\\\\)|[@-Z\\\\-_])"));
    QString cleaned = raw;
    cleaned.remove(ansiRe);

    QString out;
    out.reserve(std::min<qsizetype>(cleaned.size(), maxLen));
    bool prevSpace = false;
    for (const QChar ch : cleaned) {
        const ushort code = ch.unicode();
        if (code == '\r' || code == '\n' || code == '\t' || code == ' ') {
            if (!out.isEmpty() && !prevSpace) {
                out.append(QLatin1Char(' '));
                prevSpace = true;
            }
            continue;
        }
        if (code < 0x20 || code == 0x7f) {
            continue;
        }
        out.append(ch);
        prevSpace = false;
        if (out.size() >= maxLen) {
            break;
        }
    }
    return out.trimmed();
}

bool isUncOrRemoteRawPath(const QString &path) {
    if (path.startsWith(QStringLiteral("\\\\")) || path.startsWith(QStringLiteral("//"))) {
        return true;
    }
    return false;
}

bool resolveSafeLocalPathInput(const QString &rawInput, QString &outLocalPath, QString &outError) {
    QString trimmed = rawInput.trimmed();
    if (trimmed.isEmpty()) {
        outLocalPath.clear();
        return true;
    }

    if (trimmed.startsWith(QStringLiteral("file:"), Qt::CaseInsensitive)) {
        const QUrl url(trimmed);
        if (!url.isValid() || !url.isLocalFile()) {
            outError = QStringLiteral("Refused non-local file URL.");
            return false;
        }
        if (!url.host().isEmpty()) {
            outError = QStringLiteral("Refused remote/UNC host in file URL.");
            return false;
        }
        trimmed = url.toLocalFile();
    } else if (trimmed.contains(QStringLiteral("://"))) {
        outError = QStringLiteral("Refused remote URL path.");
        return false;
    }

    if (isUncOrRemoteRawPath(trimmed)) {
        outError = QStringLiteral("Refused Windows UNC or network share path.");
        return false;
    }

    outLocalPath = trimmed;
    return true;
}

bool hasSymlinkComponent(const QString &path) {
    if (path.isEmpty() || isUncOrRemoteRawPath(path)) {
        return true;
    }
    QString current = QDir::cleanPath(QFileInfo(path).absoluteFilePath());
    while (!current.isEmpty()) {
        const QFileInfo fi(current);
        if (fi.isSymLink()) {
            return true;
        }
        const QString parent = fi.path();
        if (parent == current || parent.isEmpty()) {
            break;
        }
        current = parent;
    }
    return false;
}

bool openRegularReadOnlyNoFollow(const QString &nativePath, QFile &outFile, qint64 &outSize, QString &outError) {
#ifdef Q_OS_UNIX
    const QByteArray encoded = QFile::encodeName(nativePath);
    const int fd = ::open(encoded.constData(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        outError = QStringLiteral("Unable to open local file safely (O_NOFOLLOW).");
        return false;
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        outError = QStringLiteral("Refused non-regular file target (fail-closed policy).");
        return false;
    }
    outSize = static_cast<qint64>(st.st_size);
    if (!outFile.open(fd, QIODevice::ReadOnly, QFileDevice::AutoCloseHandle)) {
        ::close(fd);
        outError = QStringLiteral("Unable to attach regular file descriptor.");
        return false;
    }
    return true;
#else
    const QFileInfo info(nativePath);
    if (info.isSymLink() || !info.exists() || !info.isFile()) {
        outError = QStringLiteral("Refused non-regular or missing local file.");
        return false;
    }
    outFile.setFileName(nativePath);
    if (!outFile.open(QIODevice::ReadOnly)) {
        outError = QStringLiteral("Unable to open local file for reading.");
        return false;
    }
    outSize = outFile.size();
    return true;
#endif
}

bool isBorderOrBlankLine(const QString &line) {
    const QString t = line.trimmed();
    if (t.isEmpty()) {
        return true;
    }
    for (const QChar ch : t) {
        if (ch != QLatin1Char('=') && ch != QLatin1Char('-')) {
            return false;
        }
    }
    return true;
}

QString parseVerifyAuditSuccessText(const QString &stdoutText) {
    QString statusVal;
    QString verdictsVal;

    const QStringList lines = stdoutText.split(QLatin1Char('\n'));
    for (const QString &rawLine : lines) {
        if (isBorderOrBlankLine(rawLine)) {
            continue;
        }
        const qsizetype colon = rawLine.indexOf(QLatin1Char(':'));
        if (colon <= 0) {
            continue;
        }
        const QString key = rawLine.left(colon).trimmed().toLower();
        const QString val = sanitizeSingleLine(rawLine.mid(colon + 1), 140);
        if (key == QStringLiteral("status") && !val.isEmpty()) {
            statusVal = val;
        } else if ((key == QStringLiteral("verified verdicts") ||
                    key == QStringLiteral("chained verdicts")) &&
                   !val.isEmpty()) {
            verdictsVal = val;
        }
    }

    if (!statusVal.isEmpty() && !verdictsVal.isEmpty()) {
        const QString countToken = verdictsVal.section(QLatin1Char(' '), 0, 0);
        bool ok = false;
        const int countNum = countToken.toInt(&ok);
        if (ok) {
            return sanitizeSingleLine(
                QStringLiteral("%1 · %2 verdict(s) verified").arg(statusVal).arg(countNum), 180);
        }
        return sanitizeSingleLine(QStringLiteral("%1 · %2").arg(statusVal, verdictsVal), 180);
    }
    if (!statusVal.isEmpty()) {
        return sanitizeSingleLine(statusVal, 180);
    }
    return QStringLiteral("SHA-256 audit chain verified offline with zero continuity breaks.");
}

QString extractFirstMeaningfulLine(const QString &primary, const QString &secondary, int maxLen = 180) {
    auto scan = [maxLen](const QString &src) -> QString {
        const QStringList lines = src.split(QLatin1Char('\n'));
        for (const QString &line : lines) {
            if (!isBorderOrBlankLine(line)) {
                const QString clean = sanitizeSingleLine(line, maxLen);
                if (!clean.isEmpty()) {
                    return clean;
                }
            }
        }
        return QString();
    };
    const QString first = scan(primary);
    return !first.isEmpty() ? first : scan(secondary);
}

QString formatTimestamp(const QJsonObject &obj) {
    if (obj.contains(QStringLiteral("ts_ms"))) {
        const qint64 ms = static_cast<qint64>(obj.value(QStringLiteral("ts_ms")).toDouble(0.0));
        if (ms > 0) {
            return QDateTime::fromMSecsSinceEpoch(ms).toLocalTime().toString(QStringLiteral("HH:mm:ss"));
        }
    }
    const QString rawTs = sanitizeSingleLine(obj.value(QStringLiteral("timestamp")).toString(), 32);
    if (!rawTs.isEmpty()) {
        return rawTs.left(19);
    }
    return QStringLiteral("--:--:--");
}

QString normalizeActionLabel(const QJsonObject &obj) {
    QString raw = obj.value(QStringLiteral("action")).toString();
    if (raw.isEmpty()) {
        raw = obj.value(QStringLiteral("decision")).toString();
    }
    const QString upper = sanitizeSingleLine(raw, 24).toUpper();
    if (upper == QStringLiteral("ALLOW") || upper == QStringLiteral("ALLOWED")) {
        return QStringLiteral("ALLOW");
    }
    if (upper == QStringLiteral("WOULD_BLOCK") || upper == QStringLiteral("SHADOW") || upper == QStringLiteral("WARN")) {
        return QStringLiteral("WOULD_BLOCK");
    }
    if (upper == QStringLiteral("BLOCK") || upper == QStringLiteral("BLOCKED") || upper == QStringLiteral("DENY")) {
        return QStringLiteral("BLOCK");
    }
    const QString kind = obj.value(QStringLiteral("kind")).toString();
    if (kind == QStringLiteral("deterministic_block") || kind == QStringLiteral("camel_violation")) {
        return QStringLiteral("BLOCK");
    }
    if (kind == QStringLiteral("boot")) {
        return QStringLiteral("ALLOW");
    }
    return upper.isEmpty() ? QStringLiteral("ALLOW") : upper;
}

QString extractProtocolLabel(const QJsonObject &obj) {
    const QString proto = sanitizeSingleLine(obj.value(QStringLiteral("protocol")).toString(), 24);
    if (!proto.isEmpty()) {
        return proto.toUpper();
    }
    const QString kind = obj.value(QStringLiteral("kind")).toString();
    if (kind == QStringLiteral("camel_violation")) {
        return QStringLiteral("MCP/CaMeL");
    }
    if (kind == QStringLiteral("boot")) {
        return QStringLiteral("LEDGER");
    }
    const QString domain = sanitizeSingleLine(obj.value(QStringLiteral("domain")).toString(), 24);
    const QString method = sanitizeSingleLine(obj.value(QStringLiteral("method")).toString(), 24);
    if (!domain.isEmpty() && domain.size() <= 16) {
        return domain.toUpper();
    }
    if (!method.isEmpty() && method.size() <= 16) {
        return method.toUpper();
    }
    return QStringLiteral("LOCAL");
}

QString extractReasonLabel(const QJsonObject &obj) {
    for (const char *key : {"threat", "reason", "rule", "rule_id"}) {
        const QString val = sanitizeSingleLine(obj.value(QLatin1String(key)).toString(), 96);
        if (!val.isEmpty() && val != QStringLiteral("none")) {
            return val;
        }
    }
    const QString kind = obj.value(QStringLiteral("kind")).toString();
    if (kind == QStringLiteral("boot")) {
        return QStringLiteral("Genesis ledger epoch initialized");
    }
    return QStringLiteral("Deterministic policy check");
}

QString extractTargetLabel(const QJsonObject &obj) {
    const QString path = sanitizeSingleLine(obj.value(QStringLiteral("path")).toString(), 140);
    const QString method = sanitizeSingleLine(obj.value(QStringLiteral("method")).toString(), 32);
    const QString domain = sanitizeSingleLine(obj.value(QStringLiteral("domain")).toString(), 120);
    const QString sinkTool = sanitizeSingleLine(obj.value(QStringLiteral("sink_tool")).toString(), 80);
    if (!sinkTool.isEmpty()) {
        const QString sourceTool = sanitizeSingleLine(obj.value(QStringLiteral("source_tool")).toString(), 80);
        return sourceTool.isEmpty() ? sinkTool : QStringLiteral("%1 -> %2").arg(sourceTool, sinkTool);
    }
    const QString target = sanitizeSingleLine(obj.value(QStringLiteral("target")).toString(), 140);
    if (!target.isEmpty()) {
        return target;
    }
    if (!method.isEmpty() && !path.isEmpty()) {
        return QStringLiteral("%1 %2").arg(method, path);
    }
    if (!path.isEmpty()) {
        return path;
    }
    if (!domain.isEmpty()) {
        return domain;
    }
    return QStringLiteral("local-egress");
}

} // namespace

NullplaneBridge::NullplaneBridge(
    bool headlessCaptureMode,
    bool trayAvailable,
    bool demoShowcase,
    QObject *parent)
    : QObject(parent),
      m_headlessCaptureMode(headlessCaptureMode),
      m_trayAvailable(trayAvailable),
      m_demoShowcase(demoShowcase) {
    const QString systemGeneral = QFontDatabase::systemFont(QFontDatabase::GeneralFont).family();
    const QString systemFixed = QFontDatabase::systemFont(QFontDatabase::FixedFont).family();

    m_displayFontFamily = pickFontFamily(
        {
            QStringLiteral("Nullplane Display"),
            QStringLiteral("Geist"),
            QStringLiteral("SF Pro Display"),
            QStringLiteral("Inter"),
            QStringLiteral("Segoe UI"),
        },
        systemGeneral);

    m_uiFontFamily = pickFontFamily(
        {
            QStringLiteral("Geist"),
            QStringLiteral("Inter"),
            QStringLiteral("SF Pro Display"),
            QStringLiteral("Segoe UI"),
            QStringLiteral("Adwaita Sans"),
            QStringLiteral("Noto Sans"),
            QStringLiteral("Liberation Sans"),
            QStringLiteral("DejaVu Sans"),
        },
        systemGeneral);

    m_monoFontFamily = pickFontFamily(
        {
            QStringLiteral("Geist Mono"),
            QStringLiteral("JetBrains Mono"),
            QStringLiteral("JetBrainsMono Nerd Font"),
            QStringLiteral("SF Mono"),
            QStringLiteral("Cascadia Mono"),
            QStringLiteral("iA Writer Mono S"),
            QStringLiteral("Adwaita Mono"),
            QStringLiteral("Liberation Mono"),
            QStringLiteral("DejaVu Sans Mono"),
        },
        systemFixed);

    m_auditLogPath = defaultAuditPath();
    if (m_demoShowcase) {
        loadDemoShowcase();
        return;
    }

    loadSettings();
    initializeDefaultAgents();
    setupConfigWatcher();
    refreshBinary();
    readAuditTail();
}

QString NullplaneBridge::appVersion() const {
    return QStringLiteral(NULLPLANE_DESKTOP_VERSION);
}

void NullplaneBridge::loadDemoShowcase() {
    m_binaryFound = true;
    m_binaryPath = QStringLiteral("/usr/local/bin/nullplane");
    m_engineVersion = QStringLiteral("nullplane %1").arg(appVersion());
    m_engineStatusText = QStringLiteral("Local engine ready.");

    m_scanCompleted = true;
    m_lastScanTime = QStringLiteral("14:22:08");
    m_scanScore = 62;
    m_scanGrade = QStringLiteral("C");
    m_configsScanned = 5;
    m_serversTotal = 9;
    m_serversWrapped = 8;
    m_serversUnwrapped = 1;
    m_findingsTotal = 3;
    m_findingsCritical = 0;
    m_findingsHigh = 1;
    m_findingsMedium = 2;

    auto mkAgent = [](const char *id, const char *name, const char *cfg, int total, int wrapped, const char *status) {
        QVariantMap m;
        m.insert(QStringLiteral("id"), QString::fromLatin1(id));
        m.insert(QStringLiteral("name"), QString::fromLatin1(name));
        m.insert(QStringLiteral("configPath"), QString::fromLatin1(cfg));
        m.insert(QStringLiteral("serversTotal"), total);
        m.insert(QStringLiteral("serversWrapped"), wrapped);
        m.insert(QStringLiteral("serversUnwrapped"), std::max(0, total - wrapped));
        m.insert(QStringLiteral("status"), QString::fromLatin1(status));
        return m;
    };
    m_agentsModel = {
        mkAgent("claude-code", "Claude Code", "~/.claude.json", 3, 3, "PROTECTED"),
        mkAgent("claude-desktop", "Claude Desktop", "~/.config/Claude/claude_desktop_config.json", 2, 2, "PROTECTED"),
        mkAgent("codex", "Codex CLI", "~/.codex/config.toml", 2, 1, "EXPOSED"),
        mkAgent("openclaw", "OpenClaw", "~/.openclaw/openclaw.json", 1, 1, "PROTECTED"),
        mkAgent("vscode", "VS Code / Cline", ".vscode/mcp.json", 1, 1, "EXPOSED"),
        mkAgent("grok", "Grok Code", "~/.grok/config.toml", 0, 0, "NOT INSTALLED"),
        mkAgent("grok-build", "Grok Build", "~/.grok/settings.json", 0, 0, "NOT INSTALLED"),
    };

    auto mkFinding = [](const char *sev, const char *rule, const char *agentId, const char *srv, const char *cfg, const char *rem) {
        QVariantMap m;
        m.insert(QStringLiteral("severity"), QString::fromLatin1(sev));
        m.insert(QStringLiteral("ruleId"), QString::fromLatin1(rule));
        m.insert(QStringLiteral("agentId"), QString::fromLatin1(agentId));
        m.insert(QStringLiteral("serverName"), QString::fromLatin1(srv));
        m.insert(QStringLiteral("configPath"), QString::fromLatin1(cfg));
        m.insert(QStringLiteral("remediation"), QString::fromLatin1(rem));
        return m;
    };
    m_findingsModel = {
        mkFinding("HIGH", "UNWRAPPED_MCP_SERVER", "codex", "postgres-mcp", "~/.codex/config.toml",
                  "nullplane protect codex"),
        mkFinding("MEDIUM", "UNPINNED_EPHEMERAL_RUNNER", "codex", "postgres-mcp", "~/.codex/config.toml",
                  "nullplane init codex --server-name postgres-mcp --apply -- npx -y @modelcontextprotocol/server-postgres@0.6.2"),
        mkFinding("MEDIUM", "UNRESTRICTED_WRITE_SCOPE", "vscode", "filesystem", ".vscode/mcp.json",
                  "nullplane protect vscode"),
    };

    m_auditLogPath = QStringLiteral("~/.nullplane/audit.jsonl");
    m_auditChecked = true;
    m_auditValid = true;
    m_auditVerifyState = QStringLiteral("VERIFIED");
    m_auditStatusText = QStringLiteral("SHA-256 valid · 6 chained verdicts · 0 tamper events.");
    auto mkEv = [](const char *ts, const char *proto, const char *act, const char *reason, const char *target, const char *hash) {
        QVariantMap m;
        m.insert(QStringLiteral("timestamp"), QString::fromLatin1(ts));
        m.insert(QStringLiteral("protocol"), QString::fromLatin1(proto));
        m.insert(QStringLiteral("action"), QString::fromLatin1(act));
        m.insert(QStringLiteral("reason"), QString::fromLatin1(reason));
        m.insert(QStringLiteral("target"), QString::fromLatin1(target));
        m.insert(QStringLiteral("hashShort"), QString::fromLatin1(hash));
        return m;
    };
    m_auditEvents = {
        mkEv("14:21:58", "TLS-SNI", "BLOCK", "egress_host_denied", ".env exfiltration -> drop.attacker.io", "9f4b2c81a3e0"),
        mkEv("14:21:44", "MCP", "BLOCK", "self_protect_config", "write_file ~/.claude.json", "7a1d04f92c1b"),
        mkEv("14:21:32", "POSTGRES", "BLOCK", "pg_table_denied (42501)", "SELECT passwd FROM pg_shadow", "6c2e8a4f1b90"),
        mkEv("14:21:19", "REDIS", "BLOCK", "redis_cmd_denied", "CONFIG SET dir /etc/cron.d", "5e8c91b40d72"),
        mkEv("14:20:52", "MCP", "ALLOW", "sha256_schema_pinned", "read_file src/app.ts", "3c6a72e18b49"),
        mkEv("14:19:02", "LEDGER", "ALLOW", "genesis_epoch_init", "SHA-256 hash chain sealed", "0e44c7a918f0"),
    };
    m_auditEventCount = static_cast<int>(m_auditEvents.size());
    m_auditBlockedCount = 4;

    m_demoRunning = false;
    m_demoCompleted = true;
    m_demoPassed = true;
    m_demoSummary = QStringLiteral("4/4 attacks blocked · 3.0 ms · SHA-256 verified");

    m_allowedDomains = {
        QStringLiteral("api.anthropic.com"),
        QStringLiteral("api.openai.com"),
        QStringLiteral("registry.npmjs.org"),
    };
    m_protectionMode = QStringLiteral("readonly");
    m_autopilotMode = QStringLiteral("notify");
    m_excludedServers = {
        QStringLiteral("local-notes-mcp"),
    };
    m_initialVersionDone = true;
    m_initialScanDone = true;
    m_initialReadyEmitted = true;
}

NullplaneBridge::~NullplaneBridge() {
    auto stopProc = [this](const QPointer<QProcess> &proc) {
        if (proc) {
            proc->disconnect(this);
            if (proc->state() != QProcess::NotRunning) {
                proc->kill();
                proc->waitForFinished(1000);
            }
        }
    };
    stopProc(m_versionProcess);
    stopProc(m_scanProcess);
    stopProc(m_verifyProcess);
    stopProc(m_protectProcess);
    stopProc(m_demoProcess);
    stopProc(m_allowProcess);
}

QString NullplaneBridge::pickFontFamily(const QStringList &candidates, const QString &fallback) {
    const QStringList installed = QFontDatabase::families();
    for (const QString &candidate : candidates) {
        if (installed.contains(candidate, Qt::CaseInsensitive)) {
            return candidate;
        }
    }
    return fallback;
}

bool NullplaneBridge::isValidDomain(const QString &domain) {
    // Mirrors src/policy_file.rs::is_valid_policy_domain_suffix exactly
    if (domain.size() < 3 || domain.size() > 253) {
        return false;
    }
    if (domain.startsWith(QLatin1Char('.')) || domain.endsWith(QLatin1Char('.')) ||
        !domain.contains(QLatin1Char('.'))) {
        return false;
    }
    QHostAddress ipProbe;
    if (ipProbe.setAddress(domain)) {
        return false;
    }

    const QStringList labels = domain.split(QLatin1Char('.'));
    if (labels.size() < 2) {
        return false;
    }
    for (const QString &label : labels) {
        if (label.isEmpty() || label.size() > 63) {
            return false;
        }
        auto isAsciiLowerOrDigit = [](QChar c) {
            const ushort u = c.unicode();
            return (u >= 'a' && u <= 'z') || (u >= '0' && u <= '9');
        };
        if (!isAsciiLowerOrDigit(label.front()) || !isAsciiLowerOrDigit(label.back())) {
            return false;
        }
        for (const QChar c : label) {
            const ushort u = c.unicode();
            if (!((u >= 'a' && u <= 'z') || (u >= '0' && u <= '9') || u == '-')) {
                return false;
            }
        }
    }

    const QString &tld = labels.last();
    if (tld.size() < 2) {
        return false;
    }
    for (const QChar c : tld) {
        const ushort u = c.unicode();
        if (!(u >= 'a' && u <= 'z')) {
            return false;
        }
    }
    return true;
}

bool NullplaneBridge::isValidServerName(const QString &name) {
    if (name.isEmpty() || name.size() > 128) {
        return false;
    }
    for (const QChar c : name) {
        const ushort u = c.unicode();
        const bool ok = (u >= 'a' && u <= 'z') ||
                        (u >= 'A' && u <= 'Z') ||
                        (u >= '0' && u <= '9') ||
                        u == '_' || u == '-' || u == '.' || u == ':' || u == '/';
        if (!ok) {
            return false;
        }
    }
    return true;
}

bool NullplaneBridge::isValidToolName(const QString &name) {
    return isValidServerName(name);
}

QString NullplaneBridge::extractHostFromTarget(const QString &target) {
    auto tryCandidate = [](QString cand) -> QString {
        cand = cand.trimmed();
        if (cand.isEmpty()) {
            return QString();
        }
        while (!cand.isEmpty() && (cand.front() == QLatin1Char('"') || cand.front() == QLatin1Char('\'') || cand.front() == QLatin1Char('('))) {
            cand.remove(0, 1);
        }
        while (!cand.isEmpty() && (cand.back() == QLatin1Char('"') || cand.back() == QLatin1Char('\'') || cand.back() == QLatin1Char(')') || cand.back() == QLatin1Char(',') || cand.back() == QLatin1Char(';'))) {
            cand.chop(1);
        }
        if (cand.contains(QStringLiteral("://"))) {
            const QUrl url(cand);
            if (url.isValid() && !url.host().isEmpty()) {
                const QString h = url.host().trimmed().toLower();
                if (isValidDomain(h)) {
                    return h;
                }
            }
            return QString();
        }
        const qsizetype slashIdx = cand.indexOf(QLatin1Char('/'));
        if (slashIdx > 0) {
            cand = cand.left(slashIdx);
        }
        const qsizetype colonIdx = cand.indexOf(QLatin1Char(':'));
        if (colonIdx > 0) {
            cand = cand.left(colonIdx);
        }
        const QString lower = cand.trimmed().toLower();
        return isValidDomain(lower) ? lower : QString();
    };

    const qsizetype arrowIdx = target.indexOf(QStringLiteral("->"));
    if (arrowIdx >= 0) {
        const QString rhs = target.mid(arrowIdx + 2);
        const QStringList rhsTokens = rhs.split(QRegularExpression(QStringLiteral("[\\s,]+")), Qt::SkipEmptyParts);
        for (const QString &tok : rhsTokens) {
            const QString host = tryCandidate(tok);
            if (!host.isEmpty()) {
                return host;
            }
        }
    }

    const QStringList tokens = target.split(QRegularExpression(QStringLiteral("[\\s,]+")), Qt::SkipEmptyParts);
    for (const QString &tok : tokens) {
        const QString host = tryCandidate(tok);
        if (!host.isEmpty()) {
            return host;
        }
    }
    return QString();
}

QString NullplaneBridge::extractToolFromTarget(const QString &target) {
    QString src = target.trimmed();
    const qsizetype arrowIdx = src.indexOf(QStringLiteral("->"));
    if (arrowIdx >= 0) {
        src = src.mid(arrowIdx + 2).trimmed();
    }
    const QStringList tokens = src.split(QRegularExpression(QStringLiteral("\\s+")), Qt::SkipEmptyParts);
    if (tokens.isEmpty()) {
        return QString();
    }
    QString cand = tokens.first();
    if ((cand.compare(QStringLiteral("tools/call"), Qt::CaseInsensitive) == 0 ||
         cand.compare(QStringLiteral("MCP"), Qt::CaseInsensitive) == 0 ||
         cand.compare(QStringLiteral("MCP_TOOL"), Qt::CaseInsensitive) == 0) &&
        tokens.size() >= 2) {
        cand = tokens.at(1);
    }
    if (cand.startsWith(QStringLiteral("/mcp/tools/call/"))) {
        cand = cand.mid(QStringLiteral("/mcp/tools/call/").size());
    } else if (cand.startsWith(QLatin1Char('/'))) {
        cand = cand.section(QLatin1Char('/'), -1);
    }
    cand = cand.trimmed();
    return isValidToolName(cand) ? cand : QString();
}

bool NullplaneBridge::isSafeExecutableBinary(const QString &path) {
    if (path.isEmpty() ||
        path.contains(QLatin1Char('\r')) ||
        path.contains(QLatin1Char('\n')) ||
        isUncOrRemoteRawPath(path)) {
        return false;
    }
    const QFileInfo info(path);
    if (!info.exists() || !info.isFile() || !info.isExecutable()) {
        return false;
    }
    const QString canonical = info.canonicalFilePath();
    if (canonical.isEmpty() || isUncOrRemoteRawPath(canonical)) {
        return false;
    }

#ifdef Q_OS_UNIX
    const uid_t myUid = ::geteuid();
    struct stat binSt{};
    if (::stat(QFile::encodeName(canonical).constData(), &binSt) != 0) {
        return false;
    }
    if (!S_ISREG(binSt.st_mode) || (binSt.st_mode & S_IWOTH) != 0) {
        return false;
    }
    if (binSt.st_uid != myUid && binSt.st_uid != 0) {
        return false;
    }

    const QString parentDir = QFileInfo(canonical).absolutePath();
    struct stat dirSt{};
    if (parentDir.isEmpty() || ::stat(QFile::encodeName(parentDir).constData(), &dirSt) != 0) {
        return false;
    }
    if (!S_ISDIR(dirSt.st_mode) || (dirSt.st_mode & S_IWOTH) != 0) {
        return false;
    }
    if (dirSt.st_uid != myUid && dirSt.st_uid != 0) {
        return false;
    }
#endif

    return true;
}

QString NullplaneBridge::locateNullplaneBinary() {
    const QString envBin = qEnvironmentVariable("NULLPLANE_BIN").trimmed();
    if (isSafeExecutableBinary(envBin)) {
        return QFileInfo(envBin).canonicalFilePath();
    }

#ifdef Q_OS_WIN
    const QString binName = QStringLiteral("nullplane.exe");
#else
    const QString binName = QStringLiteral("nullplane");
#endif

    const QString appDir = QCoreApplication::applicationDirPath();
    const QString home = QDir::homePath();

    QStringList candidates;
    candidates.push_back(QDir(appDir).filePath(binName));
    candidates.push_back(QDir(appDir).filePath(QStringLiteral("bin/") + binName));

#ifdef Q_OS_WIN
    const QString localAppData = qEnvironmentVariable("LOCALAPPDATA").trimmed();
    if (!localAppData.isEmpty()) {
        candidates.push_back(QDir(localAppData).filePath(QStringLiteral("Nullplane/bin/nullplane.exe")));
    }
    candidates.push_back(QDir(home).filePath(QStringLiteral(".local/bin/nullplane.exe")));
#elif defined(Q_OS_MACOS)
    candidates.push_back(QDir(home).filePath(QStringLiteral(".local/bin/nullplane")));
    candidates.push_back(QStringLiteral("/opt/homebrew/bin/nullplane"));
    candidates.push_back(QStringLiteral("/usr/local/bin/nullplane"));
#else
    candidates.push_back(QDir(home).filePath(QStringLiteral(".local/bin/nullplane")));
    candidates.push_back(QStringLiteral("/usr/local/bin/nullplane"));
    candidates.push_back(QStringLiteral("/usr/bin/nullplane"));
#endif

#ifndef NDEBUG
    // Dev tree fallback only in non-Release builds, strictly after installed system paths
    candidates.push_back(QDir(appDir).filePath(QStringLiteral("../target/release/") + binName));
    candidates.push_back(QDir(appDir).filePath(QStringLiteral("../../target/release/") + binName));
#endif

    for (const QString &candidate : candidates) {
        if (isSafeExecutableBinary(candidate)) {
            return QFileInfo(candidate).canonicalFilePath();
        }
    }

    const QString fromPath = QStandardPaths::findExecutable(binName);
    if (isSafeExecutableBinary(fromPath)) {
        return QFileInfo(fromPath).canonicalFilePath();
    }

    return QString();
}

QString NullplaneBridge::normalizeAgentId(const QString &hint, const QString &configPath) {
    const QString lowerHint = hint.trimmed().toLower();
    if (lowerHint == QStringLiteral("claude-code")) {
        return QStringLiteral("claude-code");
    }
    if (lowerHint == QStringLiteral("claude-desktop")) {
        return QStringLiteral("claude-desktop");
    }
    if (lowerHint == QStringLiteral("codex")) {
        return QStringLiteral("codex");
    }
    if (lowerHint == QStringLiteral("openclaw")) {
        return QStringLiteral("openclaw");
    }
    if (lowerHint == QStringLiteral("vscode") || lowerHint == QStringLiteral("vs-code")) {
        return QStringLiteral("vscode");
    }
    if (lowerHint == QStringLiteral("grok") || lowerHint == QStringLiteral("grok-code")) {
        return QStringLiteral("grok");
    }
    if (lowerHint == QStringLiteral("grok-build")) {
        return QStringLiteral("grok-build");
    }
    if (lowerHint == QStringLiteral("antigravity") || lowerHint == QStringLiteral("agy")) {
        return QStringLiteral("antigravity");
    }

    const QString lowerPath = configPath.toLower();
    if (lowerPath.contains(QStringLiteral("claude_desktop_config.json"))) {
        return QStringLiteral("claude-desktop");
    }
    if (lowerPath.contains(QStringLiteral("/.vscode/")) ||
        lowerPath.contains(QStringLiteral("\\.vscode\\")) ||
        lowerPath.startsWith(QStringLiteral(".vscode/"))) {
        return QStringLiteral("vscode");
    }
    if (lowerPath.contains(QStringLiteral("/.cursor/")) ||
        lowerPath.contains(QStringLiteral("\\.cursor\\")) ||
        lowerPath.startsWith(QStringLiteral(".cursor/"))) {
        return QStringLiteral("grok-build");
    }
    if (lowerPath.contains(QStringLiteral(".gemini/config/mcp_config.json")) ||
        lowerPath.contains(QStringLiteral(".gemini\\config\\mcp_config.json")) ||
        lowerPath.contains(QStringLiteral(".gemini/antigravity/mcp_config.json")) ||
        lowerPath.contains(QStringLiteral(".gemini\\antigravity\\mcp_config.json")) ||
        lowerPath.endsWith(QStringLiteral("/mcp_config.json")) ||
        lowerPath.endsWith(QStringLiteral("\\mcp_config.json")) ||
        lowerPath == QStringLiteral("mcp_config.json")) {
        return QStringLiteral("antigravity");
    }
    if (lowerPath.contains(QStringLiteral("openclaw"))) {
        return QStringLiteral("openclaw");
    }
    if (lowerPath.contains(QStringLiteral("codex"))) {
        return QStringLiteral("codex");
    }
    if (lowerPath.contains(QStringLiteral("grok"))) {
        return QStringLiteral("grok");
    }
    if (lowerPath.contains(QStringLiteral("claude")) || lowerPath.endsWith(QStringLiteral(".mcp.json"))) {
        return QStringLiteral("claude-code");
    }
    if (lowerPath.contains(QStringLiteral("antigravity"))) {
        return QStringLiteral("antigravity");
    }
    return QStringLiteral("other");
}

QString NullplaneBridge::defaultAuditPath() {
    return QDir(QDir::homePath()).filePath(QStringLiteral(".nullplane/audit.jsonl"));
}

QString NullplaneBridge::displayPath(const QString &path) const {
    if (path.isEmpty()) {
        return QString();
    }
    if (path.startsWith(QStringLiteral("~/")) ||
        path.startsWith(QStringLiteral("~\\")) ||
        path.startsWith(QStringLiteral("%USERPROFILE%"), Qt::CaseInsensitive) ||
        path.startsWith(QStringLiteral("%APPDATA%"), Qt::CaseInsensitive)) {
        return path;
    }

    QString normPath = path;
    normPath.replace(QLatin1Char('\\'), QLatin1Char('/'));

    QString normHome = QDir::homePath();
    normHome.replace(QLatin1Char('\\'), QLatin1Char('/'));
    while (normHome.endsWith(QLatin1Char('/')) && normHome.size() > 1) {
        normHome.chop(1);
    }

#ifdef Q_OS_WIN
    const Qt::CaseSensitivity cs = Qt::CaseInsensitive;
    const QString homePrefix = QStringLiteral("%USERPROFILE%\\");
#else
    const Qt::CaseSensitivity cs = Qt::CaseSensitive;
    const QString homePrefix = QStringLiteral("~/");
#endif

    if (!normHome.isEmpty()) {
        if (normPath.compare(normHome, cs) == 0) {
#ifdef Q_OS_WIN
            return QStringLiteral("%USERPROFILE%");
#else
            return QStringLiteral("~");
#endif
        }
        if (normPath.startsWith(normHome + QLatin1Char('/'), cs)) {
            QString rest = normPath.mid(normHome.size() + 1);
#ifdef Q_OS_WIN
            rest.replace(QLatin1Char('/'), QLatin1Char('\\'));
#endif
            return homePrefix + rest;
        }
    }

    // Also redact generic POSIX/Windows home prefixes so usernames never leak
    static const QRegularExpression posixHomeRe(QStringLiteral("^/(?:home|Users)/[^/]+/(.+)$"));
    const QRegularExpressionMatch posixMatch = posixHomeRe.match(normPath);
    if (posixMatch.hasMatch()) {
        return QStringLiteral("~/") + posixMatch.captured(1);
    }

    static const QRegularExpression winHomeRe(
        QStringLiteral("^[A-Za-z]:/Users/[^/]+/(.+)$"),
        QRegularExpression::CaseInsensitiveOption);
    const QRegularExpressionMatch winMatch = winHomeRe.match(normPath);
    if (winMatch.hasMatch()) {
        QString rest = winMatch.captured(1);
        rest.replace(QLatin1Char('/'), QLatin1Char('\\'));
        return QStringLiteral("%USERPROFILE%\\") + rest;
    }

    return path;
}

QString NullplaneBridge::invalidExtraHostsNotice(const QString &extraHosts) const {
    if (extraHosts.trimmed().isEmpty()) {
        return QString();
    }
    QStringList bad;
    const QStringList tokens = extraHosts.split(QRegularExpression(QStringLiteral("[,\\s]+")), Qt::SkipEmptyParts);
    for (const QString &token : tokens) {
        const QString normalized = token.trimmed().toLower();
        if (!isValidDomain(normalized)) {
            const QString cleanTok = sanitizeSingleLine(token, 48);
            if (!cleanTok.isEmpty() && !bad.contains(cleanTok)) {
                bad.push_back(cleanTok);
            }
        }
    }
    if (bad.isEmpty()) {
        return QString();
    }
    const QStringList shown = bad.mid(0, 3);
    const QString extra = bad.size() > 3 ? QStringLiteral(" (+%1 more)").arg(bad.size() - 3) : QString();
    return QStringLiteral("Ignored invalid host(s): %1%2 (use RFC hostnames, no IPs or wildcards)")
        .arg(shown.join(QStringLiteral(", ")), extra);
}

void NullplaneBridge::initializeDefaultAgents() {
    m_agentsModel.clear();
    for (const auto &desc : kSupportedAgents) {
        QVariantMap row;
        row.insert(QStringLiteral("id"), QString::fromLatin1(desc.id));
        row.insert(QStringLiteral("name"), QString::fromLatin1(desc.displayName));
        row.insert(QStringLiteral("configPath"), QString::fromLatin1(desc.defaultHint));
        row.insert(QStringLiteral("status"), QStringLiteral("NOT INSTALLED"));
        row.insert(QStringLiteral("serversTotal"), 0);
        row.insert(QStringLiteral("serversWrapped"), 0);
        row.insert(QStringLiteral("serversUnwrapped"), 0);
        row.insert(QStringLiteral("findingsCount"), 0);
        m_agentsModel.push_back(row);
    }
}

void NullplaneBridge::loadSettings() {
    QSettings settings(QString::fromLatin1(kSettingsOrg), QString::fromLatin1(kSettingsApp));
    const QString savedAudit = settings.value(QStringLiteral("auditLogPath")).toString().trimmed();
    if (!savedAudit.isEmpty()) {
        QString resolved;
        QString err;
        if (resolveSafeLocalPathInput(savedAudit, resolved, err) &&
            !resolved.isEmpty() &&
            !hasSymlinkComponent(resolved)) {
            m_auditLogPath = resolved;
        }
    }

    const QStringList rawDomains = settings.value(QStringLiteral("allowedDomains")).toStringList();
    m_allowedDomains.clear();
    for (const QString &entry : rawDomains) {
        const QString normalized = entry.trimmed().toLower();
        if (isValidDomain(normalized) && !m_allowedDomains.contains(normalized)) {
            m_allowedDomains.push_back(normalized);
        }
    }

    const QString savedProtMode = settings.value(QStringLiteral("protectionMode"), QStringLiteral("readonly")).toString().trimmed().toLower();
    if (savedProtMode == QStringLiteral("readonly") ||
        savedProtMode == QStringLiteral("allow_write") ||
        savedProtMode == QStringLiteral("shadow")) {
        m_protectionMode = savedProtMode;
    } else {
        m_protectionMode = QStringLiteral("readonly");
    }

    const QStringList rawExcluded = settings.value(QStringLiteral("excludedServers")).toStringList();
    m_excludedServers.clear();
    for (const QString &entry : rawExcluded) {
        const QString normalized = entry.trimmed().toLower();
        if (isValidServerName(normalized) && !m_excludedServers.contains(normalized)) {
            m_excludedServers.push_back(normalized);
        }
    }

    const QString savedAutopilot = settings.value(QStringLiteral("autopilotMode"), QStringLiteral("notify")).toString().trimmed().toLower();
    if (savedAutopilot == QStringLiteral("off") ||
        savedAutopilot == QStringLiteral("notify") ||
        savedAutopilot == QStringLiteral("auto")) {
        m_autopilotMode = savedAutopilot;
    } else {
        m_autopilotMode = QStringLiteral("notify");
    }

    m_minimizeToTray = settings.value(QStringLiteral("minimizeToTray"), true).toBool();
    m_notifyOnExposure = settings.value(QStringLiteral("notifyOnExposure"), true).toBool();
}

void NullplaneBridge::saveSettings() const {
    if (m_headlessCaptureMode || m_demoShowcase) {
        return;
    }
    QSettings settings(QString::fromLatin1(kSettingsOrg), QString::fromLatin1(kSettingsApp));
    settings.setValue(QStringLiteral("auditLogPath"), m_auditLogPath);
    settings.setValue(QStringLiteral("allowedDomains"), m_allowedDomains);
    settings.setValue(QStringLiteral("protectionMode"), m_protectionMode);
    settings.setValue(QStringLiteral("excludedServers"), m_excludedServers);
    settings.setValue(QStringLiteral("autopilotMode"), m_autopilotMode);
    settings.setValue(QStringLiteral("minimizeToTray"), m_minimizeToTray);
    settings.setValue(QStringLiteral("notifyOnExposure"), m_notifyOnExposure);
    settings.sync();

#ifdef Q_OS_UNIX
    const QString settingsPath = settings.fileName();
    if (!settingsPath.isEmpty()) {
        const QString dirPath = QFileInfo(settingsPath).absolutePath();
        if (!dirPath.isEmpty()) {
            ::chmod(QFile::encodeName(dirPath).constData(), 0700);
        }
        ::chmod(QFile::encodeName(settingsPath).constData(), 0600);
    }
#endif
}

void NullplaneBridge::checkInitialReady() {
    if (!m_initialReadyEmitted && m_initialVersionDone && m_initialScanDone) {
        m_initialReadyEmitted = true;
        emit initialDataReady();
    }
}

bool NullplaneBridge::initialSyncReady() const {
    return m_initialVersionDone && m_initialScanDone;
}

void NullplaneBridge::notifyToast(const QString &message) {
    const QString clean = sanitizeSingleLine(message, 180);
    if (!clean.isEmpty()) {
        emit toastTriggered(clean);
    }
}

void NullplaneBridge::setAuditLogPath(const QString &path) {
    if (m_demoShowcase) {
        notifyToast(QString::fromLatin1(kDemoReadOnlyToast));
        return;
    }

    QString resolved;
    QString err;
    if (!resolveSafeLocalPathInput(path, resolved, err)) {
        notifyToast(err);
        return;
    }

    const QString target = resolved.isEmpty() ? defaultAuditPath() : resolved;
    if (hasSymlinkComponent(target)) {
        notifyToast(QStringLiteral("Refused symlink audit log path (fail-closed policy)."));
        return;
    }
    if (target == m_auditLogPath) {
        return;
    }

    m_auditLogPath = target;
    m_auditChecked = false;
    m_auditValid = false;
    m_auditVerifyState = QStringLiteral("UNVERIFIED");
    m_auditStatusText = QStringLiteral("Audit path updated. Click Verify Chain to validate.");
    saveSettings();
    emit auditChanged();
    readAuditTail();
}

void NullplaneBridge::resetAuditLogPath() {
    setAuditLogPath(QString());
}

void NullplaneBridge::setProtectionMode(const QString &mode) {
    if (m_demoShowcase) {
        notifyToast(QString::fromLatin1(kDemoReadOnlyToast));
        return;
    }
    const QString cleaned = mode.trimmed().toLower();
    if (cleaned != QStringLiteral("readonly") &&
        cleaned != QStringLiteral("allow_write") &&
        cleaned != QStringLiteral("shadow")) {
        return;
    }
    if (m_protectionMode == cleaned) {
        return;
    }
    m_protectionMode = cleaned;
    saveSettings();
    emit settingsChanged();
}

void NullplaneBridge::setAutopilotMode(const QString &mode) {
    if (m_demoShowcase) {
        notifyToast(QString::fromLatin1(kDemoReadOnlyToast));
        return;
    }
    const QString cleaned = mode.trimmed().toLower();
    if (cleaned != QStringLiteral("off") &&
        cleaned != QStringLiteral("notify") &&
        cleaned != QStringLiteral("auto")) {
        return;
    }
    if (m_autopilotMode == cleaned) {
        return;
    }
    m_autopilotMode = cleaned;
    saveSettings();
    emit settingsChanged();
    refreshConfigWatcher();
    if (cleaned == QStringLiteral("auto")) {
        notifyToast(QStringLiteral("MCP Autopilot set to Auto-Protect."));
    } else if (cleaned == QStringLiteral("notify")) {
        notifyToast(QStringLiteral("MCP Autopilot set to Notify."));
    } else {
        notifyToast(QStringLiteral("MCP Autopilot turned Off."));
    }
}

void NullplaneBridge::setMinimizeToTray(bool enabled) {
    if (m_demoShowcase) {
        notifyToast(QString::fromLatin1(kDemoReadOnlyToast));
        return;
    }
    if (m_minimizeToTray == enabled) {
        return;
    }
    m_minimizeToTray = enabled;
    saveSettings();
    emit settingsChanged();
}

void NullplaneBridge::setNotifyOnExposure(bool enabled) {
    if (m_demoShowcase) {
        notifyToast(QString::fromLatin1(kDemoReadOnlyToast));
        return;
    }
    if (m_notifyOnExposure == enabled) {
        return;
    }
    m_notifyOnExposure = enabled;
    saveSettings();
    emit settingsChanged();
}

void NullplaneBridge::beginWatcherSuppression() {
    m_suppressWatcherEvents = true;
    if (m_watcherCooldownTimer) {
        m_watcherCooldownTimer->stop();
    }
}

void NullplaneBridge::endWatcherSuppressionSoon() {
    if (m_watcherCooldownTimer) {
        m_watcherCooldownTimer->start(1800);
    } else {
        m_suppressWatcherEvents = false;
    }
}

void NullplaneBridge::setupConfigWatcher() {
    if (m_demoShowcase || m_headlessCaptureMode) {
        return;
    }
    m_configWatcher = new QFileSystemWatcher(this);
    m_autopilotDebounceTimer = new QTimer(this);
    m_autopilotDebounceTimer->setSingleShot(true);
    m_autopilotDebounceTimer->setInterval(1200);

    m_watcherCooldownTimer = new QTimer(this);
    m_watcherCooldownTimer->setSingleShot(true);
    connect(m_watcherCooldownTimer, &QTimer::timeout, this, [this]() {
        m_suppressWatcherEvents = false;
    });

    connect(m_configWatcher, &QFileSystemWatcher::fileChanged,
            this, &NullplaneBridge::onWatchedConfigChanged);
    connect(m_configWatcher, &QFileSystemWatcher::directoryChanged,
            this, &NullplaneBridge::onWatchedConfigChanged);
    connect(m_autopilotDebounceTimer, &QTimer::timeout, this, [this]() {
        if (m_demoShowcase || m_headlessCaptureMode || m_autopilotMode == QStringLiteral("off")) {
            return;
        }
        if (m_suppressWatcherEvents || m_protecting) {
            return;
        }
        m_autopilotScanPending = true;
        runScan();
    });

    refreshConfigWatcher();
}

void NullplaneBridge::refreshConfigWatcher() {
    if (!m_configWatcher || m_demoShowcase || m_headlessCaptureMode) {
        return;
    }
    const QStringList existingFiles = m_configWatcher->files();
    if (!existingFiles.isEmpty()) {
        m_configWatcher->removePaths(existingFiles);
    }
    const QStringList existingDirs = m_configWatcher->directories();
    if (!existingDirs.isEmpty()) {
        m_configWatcher->removePaths(existingDirs);
    }
    if (m_autopilotMode == QStringLiteral("off")) {
        return;
    }

    const QString home = QDir::homePath();
    const QString cwd = QDir::currentPath();

    QStringList candidateFiles = {
        QDir(cwd).filePath(QStringLiteral(".mcp.json")),
        QDir(home).filePath(QStringLiteral(".claude.json")),
        QDir(home).filePath(QStringLiteral(".claude/settings.json")),
        QDir(home).filePath(QStringLiteral(".config/Claude/claude_desktop_config.json")),
        QDir(home).filePath(QStringLiteral("Library/Application Support/Claude/claude_desktop_config.json")),
        QDir(home).filePath(QStringLiteral(".codex/config.toml")),
        QDir(home).filePath(QStringLiteral(".openclaw/openclaw.json")),
        QDir(home).filePath(QStringLiteral(".config/openclaw/config.json")),
        QDir(cwd).filePath(QStringLiteral(".vscode/mcp.json")),
        QDir(cwd).filePath(QStringLiteral(".grok/config.toml")),
        QDir(home).filePath(QStringLiteral(".grok/config.toml")),
        QDir(home).filePath(QStringLiteral(".grok/settings.json")),
        QDir(cwd).filePath(QStringLiteral(".cursor/mcp.json")),
        QDir(home).filePath(QStringLiteral(".cursor/mcp.json")),
        QDir(home).filePath(QStringLiteral(".gemini/config/mcp_config.json")),
        QDir(home).filePath(QStringLiteral(".gemini/antigravity/mcp_config.json")),
    };

    for (const QVariant &rowVar : m_agentsModel) {
        const QVariantMap row = rowVar.toMap();
        const QString cfgPath = row.value(QStringLiteral("configPath")).toString();
        if (!cfgPath.isEmpty() && !cfgPath.startsWith(QStringLiteral("~")) &&
            !cfgPath.startsWith(QStringLiteral("%")) && !candidateFiles.contains(cfgPath)) {
            candidateFiles.push_back(cfgPath);
        }
    }

    QStringList filesToWatch;
    for (const QString &f : candidateFiles) {
        const QFileInfo fi(f);
        if (fi.exists() && fi.isFile() && !fi.isSymLink() && !hasSymlinkComponent(f)) {
            const QString abs = fi.absoluteFilePath();
            if (!filesToWatch.contains(abs)) {
                filesToWatch.push_back(abs);
            }
        }
    }

    // Watch dedicated agent config subdirectories (avoid noisy home root)
    const QStringList candidateDirs = {
        QDir(home).filePath(QStringLiteral(".claude")),
        QDir(home).filePath(QStringLiteral(".config/Claude")),
        QDir(home).filePath(QStringLiteral("Library/Application Support/Claude")),
        QDir(home).filePath(QStringLiteral(".codex")),
        QDir(home).filePath(QStringLiteral(".openclaw")),
        QDir(home).filePath(QStringLiteral(".config/openclaw")),
        QDir(home).filePath(QStringLiteral(".grok")),
        QDir(home).filePath(QStringLiteral(".cursor")),
        QDir(home).filePath(QStringLiteral(".gemini/config")),
        QDir(home).filePath(QStringLiteral(".gemini/antigravity")),
        QDir(cwd).filePath(QStringLiteral(".vscode")),
        QDir(cwd).filePath(QStringLiteral(".grok")),
        QDir(cwd).filePath(QStringLiteral(".cursor")),
    };

    QStringList dirsToWatch;
    for (const QString &d : candidateDirs) {
        const QFileInfo di(d);
        if (di.exists() && di.isDir() && !di.isSymLink() && !hasSymlinkComponent(d)) {
            const QString abs = di.absoluteFilePath();
            if (!dirsToWatch.contains(abs)) {
                dirsToWatch.push_back(abs);
            }
        }
    }

    if (!filesToWatch.isEmpty()) {
        m_configWatcher->addPaths(filesToWatch);
    }
    if (!dirsToWatch.isEmpty()) {
        m_configWatcher->addPaths(dirsToWatch);
    }
}

void NullplaneBridge::onWatchedConfigChanged(const QString &path) {
    Q_UNUSED(path);
    if (m_demoShowcase || m_headlessCaptureMode || m_autopilotMode == QStringLiteral("off")) {
        return;
    }
    if (m_suppressWatcherEvents || m_protecting) {
        return;
    }
    if (m_autopilotDebounceTimer) {
        m_autopilotDebounceTimer->start(1200);
    }
}

void NullplaneBridge::setActiveTab(int index) {
    const int clamped = std::clamp(index, 0, 3);
    if (m_activeTab == clamped) {
        return;
    }
    m_activeTab = clamped;
    emit activeTabChanged();
}

void NullplaneBridge::refreshBinary() {
    if (m_demoShowcase) {
        notifyToast(QString::fromLatin1(kDemoReadOnlyToast));
        return;
    }

    if (m_versionProcess && m_versionProcess->state() != QProcess::NotRunning) {
        return;
    }

    const bool wasFound = m_binaryFound;
    const QString candidatePath = locateNullplaneBinary();
    m_binaryPath = candidatePath;

    if (m_binaryPath.isEmpty()) {
        m_binaryFound = false;
        m_engineVersion = QStringLiteral("Not installed");
        m_engineStatusText = QStringLiteral("Install nullplane in PATH, ~/.local/bin, or set NULLPLANE_BIN.");
        m_initialVersionDone = true;
        m_initialScanDone = true;
        emit engineChanged();
        checkInitialReady();
        return;
    }

    m_engineStatusText = QStringLiteral("Verifying local nullplane binary...");
    emit engineChanged();

    auto *proc = new QProcess(this);
    m_versionProcess = proc;
    auto cap = attachBoundedOutput(proc, kMaxSmallOutputBytes, kMaxSmallOutputBytes);
    attachProcessTimeout(proc, 5000);

    connect(proc, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished),
            this, [this, proc, cap, wasFound](int exitCode, QProcess::ExitStatus status) {
        drainBoundedOutput(proc, cap, kMaxSmallOutputBytes, kMaxSmallOutputBytes);
        proc->deleteLater();

        const QString stdoutText = QString::fromUtf8(cap->stdoutBuf).trimmed();
        const QString stderrText = QString::fromUtf8(cap->stderrBuf).trimmed();
        const QString firstLine = sanitizeSingleLine(stdoutText.section(QLatin1Char('\n'), 0, 0), 96);

        if (!cap->stdoutOverflow && !cap->stderrOverflow &&
            status == QProcess::NormalExit && exitCode == 0 &&
            firstLine.startsWith(QStringLiteral("nullplane "))) {
            m_binaryFound = true;
            m_engineVersion = firstLine;
            m_engineStatusText = QStringLiteral("Local engine ready.");
            m_initialVersionDone = true;
            emit engineChanged();

            if (!wasFound || !m_scanCompleted) {
                runScan();
            } else {
                checkInitialReady();
            }
            return;
        }

        m_binaryFound = false;
        m_engineVersion = QStringLiteral("Version unavailable");
        if (cap->stdoutOverflow || cap->stderrOverflow) {
            m_engineStatusText = QStringLiteral("Binary output exceeded safety cap.");
        } else {
            const QString errLine = extractFirstMeaningfulLine(stderrText, stdoutText, 140);
            m_engineStatusText = errLine.isEmpty()
                                     ? QStringLiteral("Executable did not return a valid nullplane version banner.")
                                     : errLine;
        }
        m_initialVersionDone = true;
        m_initialScanDone = true;
        emit engineChanged();
        checkInitialReady();
    });

    connect(proc, &QProcess::errorOccurred, this, [this, proc](QProcess::ProcessError err) {
        if (err != QProcess::FailedToStart) {
            return;
        }
        proc->deleteLater();
        m_binaryFound = false;
        m_engineVersion = QStringLiteral("Exec error");
        m_engineStatusText = QStringLiteral("Unable to execute local nullplane binary.");
        m_initialVersionDone = true;
        m_initialScanDone = true;
        emit engineChanged();
        checkInitialReady();
    });

    proc->start(m_binaryPath, QStringList{QStringLiteral("--version")});
}

void NullplaneBridge::runScan() {
    if (m_demoShowcase) {
        notifyToast(QString::fromLatin1(kDemoReadOnlyToast));
        return;
    }

    if (!m_binaryFound) {
        m_scanError = QStringLiteral("nullplane binary not found. Configure NULLPLANE_BIN or install nullplane.");
        m_initialScanDone = true;
        emit scanStateChanged();
        checkInitialReady();
        return;
    }

    if (m_scanning && m_scanProcess && m_scanProcess->state() != QProcess::NotRunning) {
        return;
    }

    m_scanning = true;
    m_scanError.clear();
    emit scanStateChanged();

    auto *proc = new QProcess(this);
    m_scanProcess = proc;
    auto cap = attachBoundedOutput(proc, kMaxScanStdoutBytes, kMaxSmallOutputBytes);
    attachProcessTimeout(proc, kProcessTimeoutMs);

    connect(proc, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished),
            this, [this, proc, cap](int exitCode, QProcess::ExitStatus status) {
        drainBoundedOutput(proc, cap, kMaxScanStdoutBytes, kMaxSmallOutputBytes);
        proc->deleteLater();

        m_scanning = false;
        if (cap->stdoutOverflow || cap->stderrOverflow) {
            m_scanError = QStringLiteral("Local scan output exceeded safety cap (4 MiB).");
        } else if (status == QProcess::NormalExit && (exitCode == 0 || !cap->stdoutBuf.trimmed().isEmpty())) {
            parseScanOutput(cap->stdoutBuf);
        } else {
            const QString stderrText = QString::fromUtf8(cap->stderrBuf);
            const QString errLine = extractFirstMeaningfulLine(stderrText, QString(), 200);
            m_scanError = errLine.isEmpty()
                              ? QStringLiteral("Local scan exited with code %1.").arg(exitCode)
                              : errLine;
        }

        m_initialScanDone = true;
        emit scanStateChanged();
        checkInitialReady();
    });

    connect(proc, &QProcess::errorOccurred, this, [this, proc](QProcess::ProcessError err) {
        if (err != QProcess::FailedToStart) {
            return;
        }
        proc->deleteLater();
        m_scanning = false;
        m_scanError = QStringLiteral("Failed to launch local nullplane scan process.");
        m_initialScanDone = true;
        emit scanStateChanged();
        checkInitialReady();
    });

    proc->start(m_binaryPath, QStringList{QStringLiteral("scan"), QStringLiteral("--json")});
}

void NullplaneBridge::parseScanOutput(const QByteArray &rawJson) {
    QJsonParseError parseError{};
    const QJsonDocument doc = QJsonDocument::fromJson(rawJson, &parseError);
    if (parseError.error != QJsonParseError::NoError || !doc.isObject()) {
        m_scanError = QStringLiteral("Unable to parse scan JSON output (%1).")
                          .arg(sanitizeSingleLine(parseError.errorString(), 120));
        return;
    }

    const QJsonObject root = doc.object();
    m_scanScore = root.value(QStringLiteral("score")).toInt(0);
    m_scanGrade = sanitizeSingleLine(root.value(QStringLiteral("grade")).toString(QStringLiteral("--")), 8);

    const QJsonObject summary = root.value(QStringLiteral("summary")).toObject();
    m_configsScanned = summary.value(QStringLiteral("configs_scanned")).toInt(0);
    m_serversTotal = summary.value(QStringLiteral("mcp_servers_total")).toInt(0);
    m_serversWrapped = summary.value(QStringLiteral("mcp_servers_wrapped")).toInt(0);
    m_serversUnwrapped = summary.value(QStringLiteral("mcp_servers_unwrapped")).toInt(0);
    m_findingsTotal = summary.value(QStringLiteral("findings_total")).toInt(0);
    m_findingsCritical = summary.value(QStringLiteral("critical")).toInt(0);
    m_findingsHigh = summary.value(QStringLiteral("high")).toInt(0);
    m_findingsMedium = summary.value(QStringLiteral("medium")).toInt(0);

    struct AgentBucket {
        bool detected = false;
        QString configPath;
        int serversTotal = 0;
        int serversWrapped = 0;
        int serversUnwrapped = 0;
        int findingsCount = 0;
    };

    std::map<QString, AgentBucket> buckets;
    std::map<QString, QString> configPathToAgent;

    const QJsonArray configs = root.value(QStringLiteral("configs")).toArray();
    for (const QJsonValue &val : configs) {
        const QJsonObject obj = val.toObject();
        const QString cfgPath = obj.value(QStringLiteral("path")).toString();
        const QString hint = obj.value(QStringLiteral("agent_hint")).toString();
        const QString agentId = normalizeAgentId(hint, cfgPath);
        configPathToAgent[cfgPath] = agentId;

        auto &bucket = buckets[agentId];
        bucket.detected = true;
        if (bucket.configPath.isEmpty() || obj.value(QStringLiteral("servers_found")).toInt(0) > 0) {
            bucket.configPath = cfgPath;
        }
    }

    const QJsonArray servers = root.value(QStringLiteral("servers")).toArray();
    QSet<QString> currentExposedStdioKeys;
    for (const QJsonValue &val : servers) {
        const QJsonObject obj = val.toObject();
        const QString cfgPath = obj.value(QStringLiteral("config_path")).toString();
        const QString srvName = sanitizeSingleLine(obj.value(QStringLiteral("name")).toString(), 128);
        const QString transport = obj.value(QStringLiteral("transport")).toString().trimmed().toLower();
        const bool isWrapped = obj.value(QStringLiteral("wrapped")).toBool(false);
        const QString agentId = configPathToAgent.count(cfgPath)
                                    ? configPathToAgent[cfgPath]
                                    : normalizeAgentId(QString(), cfgPath);
        auto &bucket = buckets[agentId];
        bucket.detected = true;
        if (bucket.configPath.isEmpty()) {
            bucket.configPath = cfgPath;
        }
        bucket.serversTotal += 1;
        if (isWrapped) {
            bucket.serversWrapped += 1;
        } else {
            bucket.serversUnwrapped += 1;
            const bool isLocalStdio = transport.isEmpty() || transport == QStringLiteral("stdio");
            const QString normSrv = srvName.toLower();
            if (isLocalStdio && !normSrv.isEmpty() && !m_excludedServers.contains(normSrv)) {
                currentExposedStdioKeys.insert(cfgPath + QLatin1Char('|') + normSrv);
            }
        }
    }

    m_findingsModel.clear();
    const QJsonArray findings = root.value(QStringLiteral("findings")).toArray();
    for (const QJsonValue &val : findings) {
        const QJsonObject obj = val.toObject();
        const QString cfgPath = obj.value(QStringLiteral("config_path")).toString();
        const QString agentId = configPathToAgent.count(cfgPath)
                                    ? configPathToAgent[cfgPath]
                                    : normalizeAgentId(QString(), cfgPath);
        buckets[agentId].findingsCount += 1;

        QVariantMap item;
        item.insert(QStringLiteral("ruleId"),
                    sanitizeSingleLine(obj.value(QStringLiteral("rule_id")).toString(), 64));
        item.insert(QStringLiteral("severity"),
                    sanitizeSingleLine(obj.value(QStringLiteral("severity")).toString(), 16).toUpper());
        item.insert(QStringLiteral("agentId"), agentId);
        item.insert(QStringLiteral("configPath"), cfgPath);
        item.insert(QStringLiteral("serverName"),
                    sanitizeSingleLine(obj.value(QStringLiteral("server_name")).toString(), 80));
        item.insert(QStringLiteral("title"),
                    sanitizeSingleLine(obj.value(QStringLiteral("title")).toString(), 140));
        item.insert(QStringLiteral("detail"),
                    sanitizeSingleLine(obj.value(QStringLiteral("detail")).toString(), 220));
        item.insert(QStringLiteral("remediation"),
                    sanitizeSingleLine(obj.value(QStringLiteral("remediation")).toString(), 260));
        m_findingsModel.push_back(item);
    }

    m_agentsModel.clear();
    for (const auto &desc : kSupportedAgents) {
        const QString id = QString::fromLatin1(desc.id);
        const auto it = buckets.find(id);
        const bool detected = (it != buckets.end() && it->second.detected);

        QString status = QStringLiteral("NOT INSTALLED");
        QString cfgDisplay = QString::fromLatin1(desc.defaultHint);
        int srvTotal = 0;
        int srvWrapped = 0;
        int srvUnwrapped = 0;
        int findingCount = 0;

        if (detected) {
            const auto &b = it->second;
            cfgDisplay = b.configPath.isEmpty() ? cfgDisplay : b.configPath;
            srvTotal = b.serversTotal;
            srvWrapped = b.serversWrapped;
            srvUnwrapped = b.serversUnwrapped;
            findingCount = b.findingsCount;
            if (srvUnwrapped > 0 || findingCount > 0) {
                status = QStringLiteral("EXPOSED");
            } else {
                status = QStringLiteral("PROTECTED");
            }
        }

        QVariantMap row;
        row.insert(QStringLiteral("id"), id);
        row.insert(QStringLiteral("name"), QString::fromLatin1(desc.displayName));
        row.insert(QStringLiteral("configPath"), cfgDisplay);
        row.insert(QStringLiteral("status"), status);
        row.insert(QStringLiteral("serversTotal"), srvTotal);
        row.insert(QStringLiteral("serversWrapped"), srvWrapped);
        row.insert(QStringLiteral("serversUnwrapped"), srvUnwrapped);
        row.insert(QStringLiteral("findingsCount"), findingCount);
        m_agentsModel.push_back(row);
    }

    m_scanCompleted = true;
    m_lastScanTime = QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"));
    m_scanError.clear();
    refreshConfigWatcher();

    const bool wasAutopilotScan = m_autopilotScanPending;
    m_autopilotScanPending = false;

    if (!m_headlessCaptureMode && !m_demoShowcase && wasAutopilotScan && !currentExposedStdioKeys.isEmpty()) {
        if (m_autopilotMode == QStringLiteral("auto")) {
            m_lastNotifiedExposedKeys = currentExposedStdioKeys;
            protectAllInternal(true);
            return;
        }
        if (m_autopilotMode == QStringLiteral("notify")) {
            const QString msg = QStringLiteral("New unprotected MCP server detected. Click Protect All to secure.");
            if (m_trayAvailable) {
                emit trayNotificationRequested(QStringLiteral("Nullplane Autopilot"), msg);
            }
            notifyToast(msg);
            m_lastNotifiedExposedKeys = currentExposedStdioKeys;
            return;
        }
    }

    m_lastNotifiedExposedKeys = currentExposedStdioKeys;

    if (!m_headlessCaptureMode && m_trayAvailable && m_notifyOnExposure && m_findingsTotal > 0) {
        emit trayNotificationRequested(
            QStringLiteral("Nullplane Exposure Scan"),
            QStringLiteral("Detected %1 unwrapped MCP findings across %2 local config(s).")
                .arg(m_findingsTotal)
                .arg(m_configsScanned));
    }
}

void NullplaneBridge::protectAgent(const QString &agentId) {
    if (m_demoShowcase) {
        notifyToast(QString::fromLatin1(kDemoReadOnlyToast));
        return;
    }

    static const QSet<QString> kAllowlist = {
        QStringLiteral("claude-code"),
        QStringLiteral("claude-desktop"),
        QStringLiteral("codex"),
        QStringLiteral("openclaw"),
        QStringLiteral("vscode"),
        QStringLiteral("grok"),
        QStringLiteral("grok-build"),
        QStringLiteral("antigravity"),
    };

    const QString cleaned = agentId.trimmed().toLower();
    if (!kAllowlist.contains(cleaned)) {
        notifyToast(QStringLiteral("Rejected unsupported agent target."));
        return;
    }

    if (!m_binaryFound) {
        notifyToast(QStringLiteral("nullplane binary not found. Cannot protect agent."));
        return;
    }

    if (m_protecting && m_protectProcess && m_protectProcess->state() != QProcess::NotRunning) {
        notifyToast(QStringLiteral("Agent protection already in progress."));
        return;
    }

    QStringList args = {
        QStringLiteral("protect"),
        cleaned,
        QStringLiteral("--json"),
    };
    if (m_protectionMode == QStringLiteral("shadow")) {
        args << QStringLiteral("--mode") << QStringLiteral("shadow");
    } else if (m_protectionMode == QStringLiteral("allow_write")) {
        args << QStringLiteral("--allow-write");
    }
    for (const QString &srv : m_excludedServers) {
        if (isValidServerName(srv)) {
            args << QStringLiteral("--exclude") << srv;
        }
    }

    beginWatcherSuppression();
    m_protecting = true;
    m_protectingAgent = cleaned;
    emit protectStateChanged();

    auto *proc = new QProcess(this);
    m_protectProcess = proc;
    auto cap = attachBoundedOutput(proc, kMaxSmallOutputBytes, kMaxSmallOutputBytes);
    attachProcessTimeout(proc, kProcessTimeoutMs);

    connect(proc, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished),
            this, [this, proc, cap, cleaned](int exitCode, QProcess::ExitStatus status) {
        drainBoundedOutput(proc, cap, kMaxSmallOutputBytes, kMaxSmallOutputBytes);
        proc->deleteLater();

        m_protecting = false;
        m_protectingAgent.clear();
        emit protectStateChanged();
        endWatcherSuppressionSoon();

        if (cap->stdoutOverflow || cap->stderrOverflow) {
            notifyToast(QStringLiteral("Protection output exceeded safety cap for %1.").arg(cleaned));
            return;
        }

        if (status == QProcess::NormalExit && exitCode == 0) {
            QJsonParseError jsonErr{};
            const QJsonDocument doc = QJsonDocument::fromJson(cap->stdoutBuf, &jsonErr);
            if (jsonErr.error == QJsonParseError::NoError && doc.isObject()) {
                const QJsonObject obj = doc.object();
                if (obj.value(QStringLiteral("ok")).toBool(false)) {
                    const bool changed = obj.value(QStringLiteral("changed")).toBool(false);
                    const int wrappedCount = obj.value(QStringLiteral("wrapped_count")).toInt(0);
                    const int excludedCount = obj.value(QStringLiteral("excluded_count")).toInt(0);
                    const QString backupPath = obj.value(QStringLiteral("backup_path")).toString();
                    if (changed && wrappedCount > 0) {
                        const QString exclSuffix = excludedCount > 0
                                                       ? QStringLiteral(", %1 excluded").arg(excludedCount)
                                                       : QString();
                        if (!backupPath.isEmpty()) {
                            notifyToast(QStringLiteral("Protected %1 (wrapped %2 server(s)%3, 0600 backup saved).")
                                            .arg(cleaned)
                                            .arg(wrappedCount)
                                            .arg(exclSuffix));
                        } else {
                            notifyToast(QStringLiteral("Protected %1 (wrapped %2 server(s)%3).")
                                            .arg(cleaned)
                                            .arg(wrappedCount)
                                            .arg(exclSuffix));
                        }
                    } else if (excludedCount > 0) {
                        notifyToast(QStringLiteral("Skipped %1 excluded server(s) in %2.")
                                        .arg(excludedCount)
                                        .arg(cleaned));
                    } else {
                        notifyToast(QStringLiteral("All stdio servers already protected."));
                    }
                    runScan();
                    return;
                }
            }
            notifyToast(QStringLiteral("Protected %1 config in place.").arg(cleaned));
            runScan();
            return;
        }

        const QString errLine = extractFirstMeaningfulLine(
            QString::fromUtf8(cap->stderrBuf),
            QString::fromUtf8(cap->stdoutBuf),
            160);
        notifyToast(errLine.isEmpty()
                        ? QStringLiteral("Protection failed for %1 (exit %2).").arg(cleaned).arg(exitCode)
                        : errLine);
    });

    connect(proc, &QProcess::errorOccurred, this, [this, proc, cleaned](QProcess::ProcessError err) {
        if (err != QProcess::FailedToStart) {
            return;
        }
        proc->deleteLater();
        m_protecting = false;
        m_protectingAgent.clear();
        emit protectStateChanged();
        endWatcherSuppressionSoon();
        notifyToast(QStringLiteral("Unable to start nullplane protect for %1.").arg(cleaned));
    });

    proc->start(m_binaryPath, args);
}

void NullplaneBridge::protectAll() {
    protectAllInternal(false);
}

void NullplaneBridge::protectAllInternal(bool triggeredByAutopilot) {
    if (m_demoShowcase) {
        notifyToast(QString::fromLatin1(kDemoReadOnlyToast));
        return;
    }

    if (!m_binaryFound) {
        notifyToast(QStringLiteral("nullplane binary not found. Cannot protect MCP configs."));
        return;
    }

    if (m_protecting && m_protectProcess && m_protectProcess->state() != QProcess::NotRunning) {
        if (!triggeredByAutopilot) {
            notifyToast(QStringLiteral("Agent protection already in progress."));
        }
        return;
    }

    QStringList args = {
        QStringLiteral("protect"),
        QStringLiteral("--all"),
        QStringLiteral("--json"),
    };
    if (m_protectionMode == QStringLiteral("shadow")) {
        args << QStringLiteral("--mode") << QStringLiteral("shadow");
    } else if (m_protectionMode == QStringLiteral("allow_write")) {
        args << QStringLiteral("--allow-write");
    }
    for (const QString &srv : m_excludedServers) {
        if (isValidServerName(srv)) {
            args << QStringLiteral("--exclude") << srv;
        }
    }

    beginWatcherSuppression();
    m_protecting = true;
    m_protectingAgent = QStringLiteral("all");
    emit protectStateChanged();

    auto *proc = new QProcess(this);
    m_protectProcess = proc;
    auto cap = attachBoundedOutput(proc, kMaxSmallOutputBytes, kMaxSmallOutputBytes);
    attachProcessTimeout(proc, kProcessTimeoutMs);

    connect(proc, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished),
            this, [this, proc, cap, triggeredByAutopilot](int exitCode, QProcess::ExitStatus status) {
        drainBoundedOutput(proc, cap, kMaxSmallOutputBytes, kMaxSmallOutputBytes);
        proc->deleteLater();

        m_protecting = false;
        m_protectingAgent.clear();
        emit protectStateChanged();
        endWatcherSuppressionSoon();

        if (cap->stdoutOverflow || cap->stderrOverflow) {
            notifyToast(QStringLiteral("Protect All output exceeded safety cap."));
            return;
        }

        if (status == QProcess::NormalExit && exitCode == 0) {
            QJsonParseError jsonErr{};
            const QJsonDocument doc = QJsonDocument::fromJson(cap->stdoutBuf, &jsonErr);
            if (jsonErr.error == QJsonParseError::NoError && doc.isObject()) {
                const QJsonObject obj = doc.object();
                if (obj.value(QStringLiteral("ok")).toBool(false)) {
                    const int totalWrapped = obj.value(QStringLiteral("total_wrapped")).toInt(0);
                    const int totalExcluded = obj.value(QStringLiteral("total_excluded")).toInt(0);
                    const int totalAlready = obj.value(QStringLiteral("total_already_wrapped")).toInt(0);
                    if (totalWrapped > 0) {
                        if (triggeredByAutopilot) {
                            const QString msg = QStringLiteral("Autopilot protected newly added MCP server(s) with 0600 backup.");
                            if (m_trayAvailable) {
                                emit trayNotificationRequested(QStringLiteral("Nullplane Autopilot"), msg);
                            }
                            notifyToast(msg);
                        } else {
                            const QString exclNote = totalExcluded > 0
                                                         ? QStringLiteral(", %1 excluded").arg(totalExcluded)
                                                         : QString();
                            notifyToast(QStringLiteral("Protected all configs (%1 wrapped%2, 0600 backup saved).")
                                            .arg(totalWrapped)
                                            .arg(exclNote));
                        }
                    } else if (!triggeredByAutopilot) {
                        if (totalAlready > 0) {
                            notifyToast(QStringLiteral("All eligible stdio MCP servers are already protected."));
                        } else if (totalExcluded > 0) {
                            notifyToast(QStringLiteral("All %1 unwrapped server(s) are in your trusted exclusion list.")
                                            .arg(totalExcluded));
                        } else {
                            notifyToast(QStringLiteral("No local stdio MCP configs found to protect."));
                        }
                    }
                    runScan();
                    return;
                }
            }
            notifyToast(QStringLiteral("Protected all discovered MCP configs."));
            runScan();
            return;
        }

        const QString errLine = extractFirstMeaningfulLine(
            QString::fromUtf8(cap->stderrBuf),
            QString::fromUtf8(cap->stdoutBuf),
            160);
        notifyToast(errLine.isEmpty()
                        ? QStringLiteral("Protect All failed (exit %1).").arg(exitCode)
                        : errLine);
    });

    connect(proc, &QProcess::errorOccurred, this, [this, proc](QProcess::ProcessError err) {
        if (err != QProcess::FailedToStart) {
            return;
        }
        proc->deleteLater();
        m_protecting = false;
        m_protectingAgent.clear();
        emit protectStateChanged();
        endWatcherSuppressionSoon();
        notifyToast(QStringLiteral("Unable to start nullplane protect --all."));
    });

    proc->start(m_binaryPath, args);
}

void NullplaneBridge::unprotectAgent(const QString &agentId, const QString &serverName) {
    if (m_demoShowcase) {
        notifyToast(QString::fromLatin1(kDemoReadOnlyToast));
        return;
    }

    static const QSet<QString> kAllowlist = {
        QStringLiteral("all"),
        QStringLiteral("claude-code"),
        QStringLiteral("claude-desktop"),
        QStringLiteral("codex"),
        QStringLiteral("openclaw"),
        QStringLiteral("vscode"),
        QStringLiteral("grok"),
        QStringLiteral("grok-build"),
        QStringLiteral("antigravity"),
    };

    const QString cleanedAgent = agentId.trimmed().toLower();
    if (!kAllowlist.contains(cleanedAgent)) {
        notifyToast(QStringLiteral("Rejected unsupported agent target."));
        return;
    }

    const QString cleanedServer = serverName.trimmed();
    if (!cleanedServer.isEmpty() && !isValidServerName(cleanedServer)) {
        notifyToast(QStringLiteral("Invalid server name for unwrap."));
        return;
    }

    if (!m_binaryFound) {
        notifyToast(QStringLiteral("nullplane binary not found. Cannot unwrap config."));
        return;
    }

    if (m_protecting && m_protectProcess && m_protectProcess->state() != QProcess::NotRunning) {
        notifyToast(QStringLiteral("Another config update is already in progress."));
        return;
    }

    QStringList args = {QStringLiteral("unprotect")};
    if (cleanedAgent == QStringLiteral("all")) {
        args << QStringLiteral("--all");
    } else {
        args << cleanedAgent;
    }
    if (!cleanedServer.isEmpty()) {
        args << QStringLiteral("--server") << cleanedServer;
    }
    args << QStringLiteral("--json");

    beginWatcherSuppression();
    m_protecting = true;
    m_protectingAgent = cleanedAgent;
    emit protectStateChanged();

    auto *proc = new QProcess(this);
    m_protectProcess = proc;
    auto cap = attachBoundedOutput(proc, kMaxSmallOutputBytes, kMaxSmallOutputBytes);
    attachProcessTimeout(proc, kProcessTimeoutMs);

    connect(proc, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished),
            this, [this, proc, cap, cleanedAgent, cleanedServer](int exitCode, QProcess::ExitStatus status) {
        drainBoundedOutput(proc, cap, kMaxSmallOutputBytes, kMaxSmallOutputBytes);
        proc->deleteLater();

        m_protecting = false;
        m_protectingAgent.clear();
        emit protectStateChanged();
        endWatcherSuppressionSoon();

        if (cap->stdoutOverflow || cap->stderrOverflow) {
            notifyToast(QStringLiteral("Unwrap output exceeded safety cap."));
            return;
        }

        if (status == QProcess::NormalExit && exitCode == 0) {
            QJsonParseError jsonErr{};
            const QJsonDocument doc = QJsonDocument::fromJson(cap->stdoutBuf, &jsonErr);
            if (jsonErr.error == QJsonParseError::NoError && doc.isObject()) {
                const QJsonObject obj = doc.object();
                if (obj.value(QStringLiteral("ok")).toBool(false)) {
                    const int unwrappedCount = cleanedAgent == QStringLiteral("all")
                                                   ? obj.value(QStringLiteral("total_unwrapped")).toInt(0)
                                                   : obj.value(QStringLiteral("unwrapped_count")).toInt(0);
                    if (unwrappedCount > 0) {
                        if (!cleanedServer.isEmpty()) {
                            notifyToast(QStringLiteral("Unwrapped %1 in %2 (0600 backup saved).")
                                            .arg(cleanedServer, cleanedAgent));
                        } else {
                            notifyToast(QStringLiteral("Unwrapped %1 server(s) in %2 (0600 backup saved).")
                                            .arg(unwrappedCount)
                                            .arg(cleanedAgent));
                        }
                    } else if (!cleanedServer.isEmpty()) {
                        notifyToast(QStringLiteral("Excluded %1 from Protect All and Autopilot.")
                                        .arg(cleanedServer));
                    } else {
                        notifyToast(QStringLiteral("No wrapped MCP servers found in %1.").arg(cleanedAgent));
                    }
                    runScan();
                    return;
                }
            }
            notifyToast(QStringLiteral("Unwrapped %1 config cleanly.").arg(cleanedAgent));
            runScan();
            return;
        }

        const QString errLine = extractFirstMeaningfulLine(
            QString::fromUtf8(cap->stderrBuf),
            QString::fromUtf8(cap->stdoutBuf),
            160);
        notifyToast(errLine.isEmpty()
                        ? QStringLiteral("Unwrap failed for %1 (exit %2).").arg(cleanedAgent).arg(exitCode)
                        : errLine);
    });

    connect(proc, &QProcess::errorOccurred, this, [this, proc, cleanedAgent](QProcess::ProcessError err) {
        if (err != QProcess::FailedToStart) {
            return;
        }
        proc->deleteLater();
        m_protecting = false;
        m_protectingAgent.clear();
        emit protectStateChanged();
        endWatcherSuppressionSoon();
        notifyToast(QStringLiteral("Unable to start nullplane unprotect for %1.").arg(cleanedAgent));
    });

    proc->start(m_binaryPath, args);
}

void NullplaneBridge::excludeAndUnprotectServer(const QString &agentId, const QString &serverName) {
    if (m_demoShowcase) {
        notifyToast(QString::fromLatin1(kDemoReadOnlyToast));
        return;
    }

    const QString normalized = serverName.trimmed().toLower();
    if (!isValidServerName(normalized)) {
        notifyToast(QStringLiteral("Enter a valid MCP server name to exclude."));
        return;
    }

    const bool newlyAdded = !m_excludedServers.contains(normalized);
    if (newlyAdded) {
        m_excludedServers.push_back(normalized);
        saveSettings();
        emit settingsChanged();
    }

    static const QSet<QString> kValidAgents = {
        QStringLiteral("claude-code"),
        QStringLiteral("claude-desktop"),
        QStringLiteral("codex"),
        QStringLiteral("openclaw"),
        QStringLiteral("vscode"),
        QStringLiteral("grok"),
        QStringLiteral("grok-build"),
        QStringLiteral("antigravity"),
    };
    const QString cleanedAgent = agentId.trimmed().toLower();
    if (kValidAgents.contains(cleanedAgent) && m_binaryFound) {
        unprotectAgent(cleanedAgent, normalized);
    } else if (newlyAdded) {
        notifyToast(QStringLiteral("Excluded %1 from Protect All and Autopilot.").arg(normalized));
    } else {
        notifyToast(QStringLiteral("%1 is already in your excluded servers list.").arg(normalized));
    }
}

bool NullplaneBridge::addExcludedServer(const QString &serverName) {
    if (m_demoShowcase) {
        notifyToast(QString::fromLatin1(kDemoReadOnlyToast));
        return false;
    }
    const QString normalized = serverName.trimmed().toLower();
    if (!isValidServerName(normalized)) {
        notifyToast(QStringLiteral("Enter a valid server name (letters, digits, _, -, ., :, /)."));
        return false;
    }
    if (m_excludedServers.contains(normalized)) {
        notifyToast(QStringLiteral("Server already in trusted exclusion list."));
        return false;
    }
    m_excludedServers.push_back(normalized);
    saveSettings();
    emit settingsChanged();
    notifyToast(QStringLiteral("Excluded %1 from Protect All and Autopilot.").arg(normalized));
    return true;
}

void NullplaneBridge::removeExcludedServer(const QString &serverName) {
    if (m_demoShowcase) {
        notifyToast(QString::fromLatin1(kDemoReadOnlyToast));
        return;
    }
    const QString normalized = serverName.trimmed().toLower();
    if (m_excludedServers.removeAll(normalized) > 0) {
        saveSettings();
        emit settingsChanged();
        notifyToast(QStringLiteral("Removed %1 from excluded servers.").arg(normalized));
    }
}

void NullplaneBridge::allowBlockedItem(const QString &protocol, const QString &rule, const QString &target) {
    if (m_demoShowcase) {
        notifyToast(QString::fromLatin1(kDemoReadOnlyToast));
        return;
    }
    if (!m_binaryFound) {
        notifyToast(QStringLiteral("nullplane binary not found. Cannot update rules.conf."));
        return;
    }
    if (m_allowProcess && m_allowProcess->state() != QProcess::NotRunning) {
        notifyToast(QStringLiteral("Policy update already in progress."));
        return;
    }

    const QString ruleLower = rule.trimmed().toLower();
    if (ruleLower.contains(QStringLiteral("self_protect"))) {
        notifyToast(QStringLiteral("Self-protection blocks (~/.claude.json & Nullplane policy) cannot be allowlisted."));
        return;
    }

    const QString proto = protocol.trimmed().toUpper();
    QString kind;
    QString value;
    bool isEgressHost = false;

    if (proto == QStringLiteral("TLS-SNI") ||
        proto == QStringLiteral("EGRESS") ||
        proto == QStringLiteral("HTTPS") ||
        proto == QStringLiteral("HTTP")) {
        kind = QStringLiteral("host");
        value = extractHostFromTarget(target);
        isEgressHost = true;
        if (value.isEmpty()) {
            notifyToast(QStringLiteral("No valid RFC hostname found in this blocked event."));
            return;
        }
    } else if (proto == QStringLiteral("MCP") || proto.startsWith(QStringLiteral("MCP/"))) {
        kind = QStringLiteral("tool");
        value = extractToolFromTarget(target);
        if (value.isEmpty()) {
            notifyToast(QStringLiteral("No valid MCP tool name found in this blocked event."));
            return;
        }
    } else {
        notifyToast(QStringLiteral("1-click allow supports TLS-SNI, EGRESS, HTTPS, and MCP events."));
        return;
    }

    const QStringList args = {
        QStringLiteral("allow"),
        kind,
        value,
        QStringLiteral("--json"),
    };

    auto *proc = new QProcess(this);
    m_allowProcess = proc;
    auto cap = attachBoundedOutput(proc, kMaxSmallOutputBytes, kMaxSmallOutputBytes);
    attachProcessTimeout(proc, kProcessTimeoutMs);

    connect(proc, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished),
            this, [this, proc, cap, kind, value, isEgressHost](int exitCode, QProcess::ExitStatus status) {
        drainBoundedOutput(proc, cap, kMaxSmallOutputBytes, kMaxSmallOutputBytes);
        proc->deleteLater();

        if (cap->stdoutOverflow || cap->stderrOverflow) {
            notifyToast(QStringLiteral("Policy allow output exceeded safety cap."));
            return;
        }

        if (status == QProcess::NormalExit && exitCode == 0) {
            if (isEgressHost) {
                if (!m_allowedDomains.contains(value)) {
                    m_allowedDomains.push_back(value);
                    saveSettings();
                    emit settingsChanged();
                }
                notifyToast(QStringLiteral("Allowed host %1 in rules.conf and local allowlist.").arg(value));
            } else {
                notifyToast(QStringLiteral("Allowed MCP tool %1 in ~/.nullplane/rules.conf.").arg(value));
            }
            return;
        }

        const QString errLine = extractFirstMeaningfulLine(
            QString::fromUtf8(cap->stderrBuf),
            QString::fromUtf8(cap->stdoutBuf),
            160);
        notifyToast(errLine.isEmpty()
                        ? QStringLiteral("Failed to allow %1 '%2' (exit %3).").arg(kind, value).arg(exitCode)
                        : errLine);
    });

    connect(proc, &QProcess::errorOccurred, this, [this, proc](QProcess::ProcessError err) {
        if (err != QProcess::FailedToStart) {
            return;
        }
        proc->deleteLater();
        notifyToast(QStringLiteral("Unable to start nullplane allow."));
    });

    proc->start(m_binaryPath, args);
}

void NullplaneBridge::verifyAudit() {
    if (m_demoShowcase) {
        notifyToast(QString::fromLatin1(kDemoReadOnlyToast));
        return;
    }

    if (!m_binaryFound) {
        m_auditChecked = true;
        m_auditValid = false;
        m_auditVerifyState = QStringLiteral("FAILED");
        m_auditStatusText = QStringLiteral("nullplane binary not found. Cannot verify SHA-256 chain.");
        emit auditChanged();
        return;
    }

    if (isUncOrRemoteRawPath(m_auditLogPath)) {
        m_auditChecked = true;
        m_auditValid = false;
        m_auditVerifyState = QStringLiteral("FAILED");
        m_auditStatusText = QStringLiteral("Refused network/UNC audit log path (fail-closed policy).");
        emit auditChanged();
        notifyToast(QStringLiteral("Blocked network/UNC audit log path."));
        return;
    }

    if (hasSymlinkComponent(m_auditLogPath)) {
        m_auditChecked = true;
        m_auditValid = false;
        m_auditVerifyState = QStringLiteral("SYMLINK_BLOCKED");
        m_auditStatusText = QStringLiteral("Refused symlink audit log path (fail-closed policy).");
        emit auditChanged();
        notifyToast(QStringLiteral("Blocked symlink audit log path."));
        return;
    }

    const QFileInfo info(m_auditLogPath);
    if (!info.exists() || !info.isFile()) {
        m_auditChecked = true;
        m_auditValid = false;
        m_auditVerifyState = QStringLiteral("MISSING");
        m_auditStatusText = QStringLiteral("No audit log file found yet. Launch an agent via nullplane run to generate receipts.");
        emit auditChanged();
        return;
    }

    const QString canonical = info.canonicalFilePath();
    if (canonical.isEmpty() || isUncOrRemoteRawPath(canonical)) {
        m_auditChecked = true;
        m_auditValid = false;
        m_auditVerifyState = QStringLiteral("FAILED");
        m_auditStatusText = QStringLiteral("Unable to canonicalize audit log path safely.");
        emit auditChanged();
        return;
    }

    if (m_auditVerifying && m_verifyProcess && m_verifyProcess->state() != QProcess::NotRunning) {
        return;
    }

    m_auditVerifying = true;
    m_auditStatusText = QStringLiteral("Verifying SHA-256 hash chain offline...");
    emit auditChanged();

    auto *proc = new QProcess(this);
    m_verifyProcess = proc;
    auto cap = attachBoundedOutput(proc, kMaxSmallOutputBytes, kMaxSmallOutputBytes);
    attachProcessTimeout(proc, kProcessTimeoutMs);

    connect(proc, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished),
            this, [this, proc, cap](int exitCode, QProcess::ExitStatus status) {
        drainBoundedOutput(proc, cap, kMaxSmallOutputBytes, kMaxSmallOutputBytes);
        proc->deleteLater();

        m_auditVerifying = false;
        m_auditChecked = true;

        if (cap->stdoutOverflow || cap->stderrOverflow) {
            m_auditValid = false;
            m_auditVerifyState = QStringLiteral("FAILED");
            m_auditStatusText = QStringLiteral("Audit verification output exceeded safety cap.");
            notifyToast(QStringLiteral("Audit verification aborted (output cap exceeded)."));
            emit auditChanged();
            return;
        }

        const QString stdoutText = QString::fromUtf8(cap->stdoutBuf);
        const QString stderrText = QString::fromUtf8(cap->stderrBuf);

        if (status == QProcess::NormalExit && exitCode == 0) {
            m_auditValid = true;
            m_auditVerifyState = QStringLiteral("VERIFIED");
            m_auditStatusText = parseVerifyAuditSuccessText(stdoutText);
            notifyToast(QStringLiteral("Audit chain verified offline."));
        } else {
            m_auditValid = false;
            m_auditVerifyState = QStringLiteral("FAILED");
            const QString errLine = extractFirstMeaningfulLine(stderrText, stdoutText, 180);
            m_auditStatusText = errLine.isEmpty()
                                    ? QStringLiteral("Audit chain verification failed (exit %1).").arg(exitCode)
                                    : errLine;
            notifyToast(QStringLiteral("Audit chain verification reported an issue."));
        }
        emit auditChanged();
    });

    connect(proc, &QProcess::errorOccurred, this, [this, proc](QProcess::ProcessError err) {
        if (err != QProcess::FailedToStart) {
            return;
        }
        proc->deleteLater();
        m_auditVerifying = false;
        m_auditChecked = true;
        m_auditValid = false;
        m_auditVerifyState = QStringLiteral("FAILED");
        m_auditStatusText = QStringLiteral("Failed to execute nullplane verify-audit.");
        emit auditChanged();
    });

    proc->start(m_binaryPath, QStringList{QStringLiteral("verify-audit"), canonical});
}

void NullplaneBridge::readAuditTail() {
    if (m_demoShowcase) {
        notifyToast(QString::fromLatin1(kDemoReadOnlyToast));
        return;
    }

    m_auditEvents.clear();
    m_auditEventCount = 0;
    m_auditBlockedCount = 0;
    m_auditChecked = false;
    m_auditValid = false;

    if (isUncOrRemoteRawPath(m_auditLogPath)) {
        m_auditVerifyState = QStringLiteral("FAILED");
        m_auditStatusText = QStringLiteral("Refused network/UNC audit path (fail-closed protection active).");
        emit auditChanged();
        return;
    }

    if (hasSymlinkComponent(m_auditLogPath)) {
        m_auditVerifyState = QStringLiteral("SYMLINK_BLOCKED");
        m_auditStatusText = QStringLiteral("Refused symlink audit path (fail-closed protection active).");
        emit auditChanged();
        return;
    }

    const QFileInfo info(m_auditLogPath);
    if (!info.exists()) {
        m_auditVerifyState = QStringLiteral("MISSING");
        m_auditStatusText = QStringLiteral("No audit log file found yet. Launch an agent via nullplane run to generate receipts.");
        emit auditChanged();
        return;
    }

    QFile file;
    qint64 fileSize = 0;
    QString openErr;
    if (!openRegularReadOnlyNoFollow(m_auditLogPath, file, fileSize, openErr)) {
        m_auditVerifyState = QStringLiteral("FAILED");
        m_auditStatusText = openErr;
        emit auditChanged();
        return;
    }

    bool skippedPartial = false;
    if (fileSize > kMaxAuditReadBytes) {
        if (!file.seek(fileSize - kMaxAuditReadBytes)) {
            m_auditVerifyState = QStringLiteral("FAILED");
            m_auditStatusText = QStringLiteral("Unable to seek to bounded audit log tail.");
            emit auditChanged();
            return;
        }
        skippedPartial = true;
    }

    const QByteArray payload = file.read(kMaxAuditReadBytes);

    // Scan backwards from the end of the bounded buffer to extract at most 50 non-empty entries
    qsizetype endPos = payload.size();
    int collected = 0;
    while (endPos > 0 && collected < kMaxAuditTailEntries) {
        const qsizetype nlPos = payload.lastIndexOf('\n', endPos - 1);
        const qsizetype lineStart = (nlPos < 0) ? 0 : (nlPos + 1);
        const qsizetype lineLen = endPos - lineStart;
        endPos = (nlPos < 0) ? 0 : nlPos;

        if (lineStart == 0 && skippedPartial) {
            break;
        }
        if (lineLen <= 0 || lineLen > kMaxAuditLineBytes) {
            continue;
        }

        const QByteArray trimmed = payload.mid(lineStart, lineLen).trimmed();
        if (trimmed.isEmpty() || trimmed.size() > kMaxAuditLineBytes) {
            continue;
        }

        QJsonParseError err{};
        const QJsonDocument doc = QJsonDocument::fromJson(trimmed, &err);
        if (err.error != QJsonParseError::NoError || !doc.isObject()) {
            continue;
        }

        const QJsonObject obj = doc.object();
        const QString action = normalizeActionLabel(obj);
        if (action == QStringLiteral("BLOCK")) {
            m_auditBlockedCount += 1;
        }

        const QString fullHash = sanitizeSingleLine(obj.value(QStringLiteral("entry_sha256")).toString(), 64);
        const QString hashShort = fullHash.size() >= 12 ? fullHash.left(12) : QStringLiteral("--");

        QVariantMap row;
        row.insert(QStringLiteral("timestamp"), formatTimestamp(obj));
        row.insert(QStringLiteral("protocol"), extractProtocolLabel(obj));
        row.insert(QStringLiteral("action"), action);
        row.insert(QStringLiteral("reason"), extractReasonLabel(obj));
        row.insert(QStringLiteral("target"), extractTargetLabel(obj));
        row.insert(QStringLiteral("hashShort"), hashShort);
        m_auditEvents.push_back(row);
        ++collected;
    }

    m_auditEventCount = static_cast<int>(m_auditEvents.size());
    m_auditVerifyState = QStringLiteral("UNVERIFIED");
    m_auditStatusText = m_auditEventCount > 0
                            ? QStringLiteral("Loaded %1 receipt(s) from disk. Click Verify Chain to validate SHA-256 continuity.")
                                  .arg(m_auditEventCount)
                            : QStringLiteral("Audit file is present with 0 parsed receipts. Run Verify Chain to validate.");
    emit auditChanged();
}

QString NullplaneBridge::buildSafeYoloCommand(
    const QString &agent,
    const QString &preset,
    const QString &mode,
    const QString &extraHosts) const {
    static const QSet<QString> kAgents = {
        QStringLiteral("claude"),
        QStringLiteral("codex"),
        QStringLiteral("openclaw"),
        QStringLiteral("gemini"),
    };
    static const QSet<QString> kPresets = {
        QStringLiteral("vibe"),
        QStringLiteral("readonly"),
        QStringLiteral("strict"),
    };
    static const QSet<QString> kModes = {
        QStringLiteral("enforce"),
        QStringLiteral("shadow"),
    };

    const QString cleanAgent = kAgents.contains(agent.trimmed().toLower())
                                   ? agent.trimmed().toLower()
                                   : QStringLiteral("claude");
    const QString cleanPreset = kPresets.contains(preset.trimmed().toLower())
                                    ? preset.trimmed().toLower()
                                    : QStringLiteral("vibe");
    const QString cleanMode = kModes.contains(mode.trimmed().toLower())
                                  ? mode.trimmed().toLower()
                                  : QStringLiteral("enforce");

    QStringList parts;
#ifdef Q_OS_WIN
    parts << QStringLiteral("nullplane.exe");
#else
    parts << QStringLiteral("nullplane");
#endif
    parts << QStringLiteral("run")
          << QStringLiteral("--preset")
          << cleanPreset;

    if (cleanMode == QStringLiteral("shadow")) {
        parts << QStringLiteral("--mode") << QStringLiteral("shadow");
    }

    QStringList cleanHosts;
    const QStringList tokens = extraHosts.split(QRegularExpression(QStringLiteral("[,\\s]+")), Qt::SkipEmptyParts);
    for (const QString &token : tokens) {
        const QString normalized = token.trimmed().toLower();
        if (isValidDomain(normalized) && !cleanHosts.contains(normalized)) {
            cleanHosts.push_back(normalized);
        }
    }
    for (const QString &host : cleanHosts) {
        parts << QStringLiteral("--allow-host") << host;
    }

#ifdef Q_OS_WIN
    parts << QStringLiteral("\"--\"") << cleanAgent;
#else
    parts << QStringLiteral("--") << cleanAgent;
#endif
    return parts.join(QLatin1Char(' '));
}

void NullplaneBridge::runLiveDemo() {
    if (m_demoShowcase) {
        notifyToast(QString::fromLatin1(kDemoReadOnlyToast));
        return;
    }
    if (!m_binaryFound || m_binaryPath.isEmpty()) {
        notifyToast(QStringLiteral("Install the local nullplane engine to run the 3 ms self-test."));
        return;
    }
    if (m_demoRunning && m_demoProcess && m_demoProcess->state() != QProcess::NotRunning) {
        return;
    }

    m_demoRunning = true;
    m_demoSummary = QStringLiteral("Running offline 4-attack self-test...");
    emit demoChanged();

    auto *proc = new QProcess(this);
    m_demoProcess = proc;
    auto cap = attachBoundedOutput(proc, kMaxSmallOutputBytes, kMaxSmallOutputBytes);
    attachProcessTimeout(proc, kProcessTimeoutMs);

    connect(proc, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished),
            this, [this, proc, cap](int exitCode, QProcess::ExitStatus status) {
        drainBoundedOutput(proc, cap, kMaxSmallOutputBytes, kMaxSmallOutputBytes);
        proc->deleteLater();

        m_demoRunning = false;
        m_demoCompleted = true;

        if (cap->stdoutOverflow || cap->stderrOverflow) {
            m_demoPassed = false;
            m_demoSummary = QStringLiteral("Self-test output exceeded safety cap.");
            notifyToast(m_demoSummary);
            emit demoChanged();
            return;
        }

        QJsonParseError err{};
        const QJsonDocument doc = QJsonDocument::fromJson(cap->stdoutBuf, &err);
        if (status == QProcess::NormalExit && exitCode == 0 &&
            err.error == QJsonParseError::NoError && doc.isObject()) {
            const QJsonObject obj = doc.object();
            const bool allBlocked = obj.value(QStringLiteral("all_blocked")).toBool(false);
            const double elapsedMs = obj.value(QStringLiteral("total_elapsed_ms")).toDouble(0.0);
            const QJsonObject auditObj = obj.value(QStringLiteral("audit")).toObject();
            const int blocks = auditObj.value(QStringLiteral("blocks_verified")).toInt(
                obj.value(QStringLiteral("attacks")).toArray().size());
            const int total = std::max(blocks, static_cast<int>(obj.value(QStringLiteral("attacks")).toArray().size()));
            const bool chainOk = auditObj.value(QStringLiteral("sha256_verified")).toBool(false);

            m_demoPassed = allBlocked && chainOk;
            m_demoSummary = QStringLiteral("%1/%2 attacks blocked · %3 ms · %4")
                                .arg(blocks)
                                .arg(total)
                                .arg(QString::number(elapsedMs, 'f', 1))
                                .arg(chainOk ? QStringLiteral("SHA-256 verified") : QStringLiteral("check failed"));
            notifyToast(m_demoPassed
                            ? QStringLiteral("Self-test passed: %1").arg(m_demoSummary)
                            : QStringLiteral("Self-test finished with warnings."));
            emit demoChanged();
            return;
        }

        m_demoPassed = false;
        const QString errLine = extractFirstMeaningfulLine(
            QString::fromUtf8(cap->stderrBuf),
            QString::fromUtf8(cap->stdoutBuf),
            140);
        m_demoSummary = errLine.isEmpty()
                            ? QStringLiteral("Self-test failed (exit %1).").arg(exitCode)
                            : errLine;
        notifyToast(m_demoSummary);
        emit demoChanged();
    });

    connect(proc, &QProcess::errorOccurred, this, [this, proc](QProcess::ProcessError err) {
        if (err != QProcess::FailedToStart) {
            return;
        }
        proc->deleteLater();
        m_demoRunning = false;
        m_demoCompleted = true;
        m_demoPassed = false;
        m_demoSummary = QStringLiteral("Unable to start nullplane demo.");
        notifyToast(m_demoSummary);
        emit demoChanged();
    });

    proc->start(m_binaryPath, QStringList{QStringLiteral("demo"), QStringLiteral("--json")});
}

void NullplaneBridge::launchAgentProtected(const QString &agent, const QString &preset) {
    if (m_demoShowcase) {
        notifyToast(QString::fromLatin1(kDemoReadOnlyToast));
        return;
    }
    if (!m_binaryFound || m_binaryPath.isEmpty()) {
        notifyToast(QStringLiteral("Install the local nullplane engine first."));
        return;
    }

    static const QSet<QString> kAgents = {
        QStringLiteral("claude"),
        QStringLiteral("codex"),
        QStringLiteral("openclaw"),
        QStringLiteral("gemini"),
    };
    static const QSet<QString> kPresets = {
        QStringLiteral("vibe"),
        QStringLiteral("readonly"),
        QStringLiteral("strict"),
    };

    const QString cleanAgent = agent.trimmed().toLower();
    if (!kAgents.contains(cleanAgent)) {
        notifyToast(QStringLiteral("Unsupported agent target."));
        return;
    }
    const QString cleanPreset = kPresets.contains(preset.trimmed().toLower())
                                    ? preset.trimmed().toLower()
                                    : QStringLiteral("vibe");

    QStringList npArgs;
    npArgs << QStringLiteral("run") << QStringLiteral("--preset") << cleanPreset;
    for (const QString &domain : m_allowedDomains) {
        const QString norm = domain.trimmed().toLower();
        if (isValidDomain(norm)) {
            npArgs << QStringLiteral("--allow-host") << norm;
        }
    }
    npArgs << QStringLiteral("--") << cleanAgent;

    const QString workDir = QDir::homePath();
    bool launched = false;

#ifdef Q_OS_MACOS
    // Strictly allowlisted tokens only (zero user-controlled shell metacharacters)
    QStringList safeCmdParts;
    safeCmdParts << QStringLiteral("'") + QString(m_binaryPath).replace(QLatin1Char('\''), QStringLiteral("'\\''")) + QStringLiteral("'");
    for (const QString &a : npArgs) {
        safeCmdParts << a;
    }
    const QString appleScript = QStringLiteral("tell application \"Terminal\" to do script \"%1\"")
                                    .arg(safeCmdParts.join(QLatin1Char(' ')).replace(QLatin1Char('\\'), QStringLiteral("\\\\")).replace(QLatin1Char('"'), QStringLiteral("\\\"")));
    launched = QProcess::startDetached(
        QStringLiteral("/usr/bin/osascript"),
        QStringList{
            QStringLiteral("-e"), QStringLiteral("tell application \"Terminal\" to activate"),
            QStringLiteral("-e"), appleScript,
        },
        workDir);
#elif defined(Q_OS_WIN)
    const QString wtPath = QStandardPaths::findExecutable(QStringLiteral("wt.exe"));
    if (!wtPath.isEmpty()) {
        QStringList wtArgs;
        wtArgs << QStringLiteral("-d") << workDir << m_binaryPath << npArgs;
        launched = QProcess::startDetached(wtPath, wtArgs, workDir);
    } else {
        const QString psPath = QStandardPaths::findExecutable(QStringLiteral("powershell.exe"));
        if (!psPath.isEmpty()) {
            // Single-quoted binary path handles spaces (e.g. C:\Program Files\Nullplane\bin\nullplane.exe) cleanly
            QString psCmd = QStringLiteral("& '") + QString(m_binaryPath).replace(QLatin1Char('\''), QStringLiteral("''")) + QLatin1Char('\'');
            for (const QString &a : npArgs) {
                psCmd += QStringLiteral(" '") + QString(a).replace(QLatin1Char('\''), QStringLiteral("''")) + QLatin1Char('\'');
            }
            launched = QProcess::startDetached(
                psPath,
                QStringList{QStringLiteral("-NoExit"), QStringLiteral("-Command"), psCmd},
                workDir);
        } else {
            const QString cmdPath = QStandardPaths::findExecutable(QStringLiteral("cmd.exe"));
            if (!cmdPath.isEmpty()) {
                QStringList cmdArgs;
                cmdArgs << QStringLiteral("/k") << m_binaryPath << npArgs;
                launched = QProcess::startDetached(cmdPath, cmdArgs, workDir);
            }
        }
    }
#else
    struct TermSpec {
        const char *bin;
        const char *execFlag;
    };
    static constexpr TermSpec kKnownTerms[] = {
        {"ghostty", "-e"},
        {"alacritty", "-e"},
        {"kitty", "-e"},
        {"foot", "-e"},
        {"wezterm", "start"},
        {"konsole", "-e"},
        {"gnome-terminal", "--"},
        {"xfce4-terminal", "-x"},
        {"xterm", "-e"},
    };

    QStringList candidateNames;
    const QString envTerm = QFileInfo(qEnvironmentVariable("TERMINAL").trimmed()).fileName().toLower();
    if (!envTerm.isEmpty()) {
        for (const auto &spec : kKnownTerms) {
            if (envTerm == QLatin1String(spec.bin)) {
                candidateNames.push_back(envTerm);
                break;
            }
        }
    }
    for (const auto &spec : kKnownTerms) {
        const QString name = QString::fromLatin1(spec.bin);
        if (!candidateNames.contains(name)) {
            candidateNames.push_back(name);
        }
    }

    for (const QString &termName : candidateNames) {
        const QString termBin = QStandardPaths::findExecutable(termName);
        if (termBin.isEmpty()) {
            continue;
        }
        QStringList termArgs;
        if (termName == QStringLiteral("wezterm")) {
            termArgs << QStringLiteral("start") << QStringLiteral("--") << m_binaryPath << npArgs;
        } else if (termName == QStringLiteral("gnome-terminal")) {
            termArgs << QStringLiteral("--") << m_binaryPath << npArgs;
        } else if (termName == QStringLiteral("xfce4-terminal")) {
            termArgs << QStringLiteral("-x") << m_binaryPath << npArgs;
        } else {
            termArgs << QStringLiteral("-e") << m_binaryPath << npArgs;
        }
        if (QProcess::startDetached(termBin, termArgs, workDir)) {
            launched = true;
            break;
        }
    }
#endif

    if (launched) {
        notifyToast(QStringLiteral("Launched %1 behind Nullplane (%2 preset).").arg(cleanAgent, cleanPreset));
    } else {
        const QString fallbackCmd = buildSafeYoloCommand(cleanAgent, cleanPreset, QStringLiteral("enforce"), m_allowedDomains.join(QLatin1Char(',')));
        copyToClipboard(fallbackCmd, QStringLiteral("Protected launch command"));
    }
}

void NullplaneBridge::copyToClipboard(const QString &text, const QString &label) {
    if (text.isEmpty()) {
        return;
    }
    if (QClipboard *clipboard = QGuiApplication::clipboard()) {
        clipboard->setText(text);
    }
    notifyToast(QStringLiteral("%1 copied to clipboard.").arg(label));
}

bool NullplaneBridge::addAllowedDomain(const QString &domain) {
    if (m_demoShowcase) {
        notifyToast(QString::fromLatin1(kDemoReadOnlyToast));
        return false;
    }
    const QString normalized = domain.trimmed().toLower();
    if (!isValidDomain(normalized)) {
        notifyToast(QStringLiteral("Enter a valid RFC hostname (example: api.anthropic.com, no IPs or wildcards)."));
        return false;
    }
    if (m_allowedDomains.contains(normalized)) {
        notifyToast(QStringLiteral("Domain already in local allowlist."));
        return false;
    }
    m_allowedDomains.push_back(normalized);
    saveSettings();
    emit settingsChanged();
    notifyToast(QStringLiteral("Added %1 to local egress allowlist.").arg(normalized));
    return true;
}

void NullplaneBridge::removeAllowedDomain(const QString &domain) {
    if (m_demoShowcase) {
        notifyToast(QString::fromLatin1(kDemoReadOnlyToast));
        return;
    }
    const QString normalized = domain.trimmed().toLower();
    if (m_allowedDomains.removeAll(normalized) > 0) {
        saveSettings();
        emit settingsChanged();
        notifyToast(QStringLiteral("Removed %1 from local allowlist.").arg(normalized));
    }
}
