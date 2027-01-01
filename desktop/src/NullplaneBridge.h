#pragma once

#include <QFileSystemWatcher>
#include <QObject>
#include <QPointer>
#include <QProcess>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QTimer>
#include <QVariantList>

class NullplaneBridge : public QObject {
    Q_OBJECT

    Q_PROPERTY(QString displayFontFamily READ displayFontFamily CONSTANT)
    Q_PROPERTY(QString uiFontFamily READ uiFontFamily CONSTANT)
    Q_PROPERTY(QString monoFontFamily READ monoFontFamily CONSTANT)
    Q_PROPERTY(QString appVersion READ appVersion CONSTANT)

    Q_PROPERTY(QString binaryPath READ binaryPath NOTIFY engineChanged)
    Q_PROPERTY(bool binaryFound READ binaryFound NOTIFY engineChanged)
    Q_PROPERTY(QString engineVersion READ engineVersion NOTIFY engineChanged)
    Q_PROPERTY(QString engineStatusText READ engineStatusText NOTIFY engineChanged)

    Q_PROPERTY(bool scanning READ scanning NOTIFY scanStateChanged)
    Q_PROPERTY(bool scanCompleted READ scanCompleted NOTIFY scanStateChanged)
    Q_PROPERTY(QString lastScanTime READ lastScanTime NOTIFY scanStateChanged)
    Q_PROPERTY(int scanScore READ scanScore NOTIFY scanStateChanged)
    Q_PROPERTY(QString scanGrade READ scanGrade NOTIFY scanStateChanged)
    Q_PROPERTY(int configsScanned READ configsScanned NOTIFY scanStateChanged)
    Q_PROPERTY(int serversTotal READ serversTotal NOTIFY scanStateChanged)
    Q_PROPERTY(int serversWrapped READ serversWrapped NOTIFY scanStateChanged)
    Q_PROPERTY(int serversUnwrapped READ serversUnwrapped NOTIFY scanStateChanged)
    Q_PROPERTY(int totalServersCount READ totalServersCount NOTIFY scanStateChanged)
    Q_PROPERTY(int wrappedServersCount READ wrappedServersCount NOTIFY scanStateChanged)
    Q_PROPERTY(int findingsTotal READ findingsTotal NOTIFY scanStateChanged)
    Q_PROPERTY(int findingsCritical READ findingsCritical NOTIFY scanStateChanged)
    Q_PROPERTY(int findingsHigh READ findingsHigh NOTIFY scanStateChanged)
    Q_PROPERTY(int findingsMedium READ findingsMedium NOTIFY scanStateChanged)
    Q_PROPERTY(QString scanError READ scanError NOTIFY scanStateChanged)
    Q_PROPERTY(QVariantList agentsModel READ agentsModel NOTIFY scanStateChanged)
    Q_PROPERTY(QVariantList findingsModel READ findingsModel NOTIFY scanStateChanged)

    Q_PROPERTY(bool protecting READ protecting NOTIFY protectStateChanged)
    Q_PROPERTY(QString protectingAgent READ protectingAgent NOTIFY protectStateChanged)

    Q_PROPERTY(bool demoRunning READ demoRunning NOTIFY demoChanged)
    Q_PROPERTY(bool demoCompleted READ demoCompleted NOTIFY demoChanged)
    Q_PROPERTY(bool demoPassed READ demoPassed NOTIFY demoChanged)
    Q_PROPERTY(QString demoSummary READ demoSummary NOTIFY demoChanged)

    Q_PROPERTY(QString auditLogPath READ auditLogPath WRITE setAuditLogPath NOTIFY auditChanged)
    Q_PROPERTY(bool auditVerifying READ auditVerifying NOTIFY auditChanged)
    Q_PROPERTY(bool auditChecked READ auditChecked NOTIFY auditChanged)
    Q_PROPERTY(bool auditValid READ auditValid NOTIFY auditChanged)
    Q_PROPERTY(QString auditVerifyState READ auditVerifyState NOTIFY auditChanged)
    Q_PROPERTY(QString auditStatusText READ auditStatusText NOTIFY auditChanged)
    Q_PROPERTY(QVariantList auditEvents READ auditEvents NOTIFY auditChanged)
    Q_PROPERTY(int auditEventCount READ auditEventCount NOTIFY auditChanged)
    Q_PROPERTY(int auditBlockedCount READ auditBlockedCount NOTIFY auditChanged)

    Q_PROPERTY(QStringList allowedDomains READ allowedDomains NOTIFY settingsChanged)
    Q_PROPERTY(QString protectionMode READ protectionMode WRITE setProtectionMode NOTIFY settingsChanged)
    Q_PROPERTY(QStringList excludedServers READ excludedServers NOTIFY settingsChanged)
    Q_PROPERTY(QString autopilotMode READ autopilotMode WRITE setAutopilotMode NOTIFY settingsChanged)
    Q_PROPERTY(bool minimizeToTray READ minimizeToTray WRITE setMinimizeToTray NOTIFY settingsChanged)
    Q_PROPERTY(bool notifyOnExposure READ notifyOnExposure WRITE setNotifyOnExposure NOTIFY settingsChanged)
    Q_PROPERTY(bool trayAvailable READ trayAvailable CONSTANT)

    Q_PROPERTY(int activeTab READ activeTab WRITE setActiveTab NOTIFY activeTabChanged)

public:
    explicit NullplaneBridge(
        bool headlessCaptureMode,
        bool trayAvailable,
        bool demoShowcase = false,
        QObject *parent = nullptr);
    ~NullplaneBridge() override;

    QString displayFontFamily() const { return m_displayFontFamily; }
    QString uiFontFamily() const { return m_uiFontFamily; }
    QString monoFontFamily() const { return m_monoFontFamily; }
    QString appVersion() const;

    QString binaryPath() const { return m_binaryPath; }
    bool binaryFound() const { return m_binaryFound; }
    QString engineVersion() const { return m_engineVersion; }
    QString engineStatusText() const { return m_engineStatusText; }

    bool scanning() const { return m_scanning; }
    bool scanCompleted() const { return m_scanCompleted; }
    QString lastScanTime() const { return m_lastScanTime; }
    int scanScore() const { return m_scanScore; }
    QString scanGrade() const { return m_scanGrade; }
    int configsScanned() const { return m_configsScanned; }
    int serversTotal() const { return m_serversTotal; }
    int serversWrapped() const { return m_serversWrapped; }
    int serversUnwrapped() const { return m_serversUnwrapped; }
    int totalServersCount() const { return m_serversTotal; }
    int wrappedServersCount() const { return m_serversWrapped; }
    int findingsTotal() const { return m_findingsTotal; }
    int findingsCritical() const { return m_findingsCritical; }
    int findingsHigh() const { return m_findingsHigh; }
    int findingsMedium() const { return m_findingsMedium; }
    QString scanError() const { return m_scanError; }
    QVariantList agentsModel() const { return m_agentsModel; }
    QVariantList findingsModel() const { return m_findingsModel; }

    bool protecting() const { return m_protecting; }
    QString protectingAgent() const { return m_protectingAgent; }

    bool demoRunning() const { return m_demoRunning; }
    bool demoCompleted() const { return m_demoCompleted; }
    bool demoPassed() const { return m_demoPassed; }
    QString demoSummary() const { return m_demoSummary; }

    QString auditLogPath() const { return m_auditLogPath; }
    void setAuditLogPath(const QString &path);
    bool auditVerifying() const { return m_auditVerifying; }
    bool auditChecked() const { return m_auditChecked; }
    bool auditValid() const { return m_auditValid; }
    QString auditVerifyState() const { return m_auditVerifyState; }
    QString auditStatusText() const { return m_auditStatusText; }
    QVariantList auditEvents() const { return m_auditEvents; }
    int auditEventCount() const { return m_auditEventCount; }
    int auditBlockedCount() const { return m_auditBlockedCount; }

    QStringList allowedDomains() const { return m_allowedDomains; }
    QString protectionMode() const { return m_protectionMode; }
    void setProtectionMode(const QString &mode);
    QStringList excludedServers() const { return m_excludedServers; }
    QString autopilotMode() const { return m_autopilotMode; }
    void setAutopilotMode(const QString &mode);
    bool minimizeToTray() const { return m_minimizeToTray; }
    void setMinimizeToTray(bool enabled);
    bool notifyOnExposure() const { return m_notifyOnExposure; }
    void setNotifyOnExposure(bool enabled);
    bool trayAvailable() const { return m_trayAvailable; }

    int activeTab() const { return m_activeTab; }
    void setActiveTab(int index);

    bool initialSyncReady() const;

    Q_INVOKABLE void refreshBinary();
    Q_INVOKABLE void runScan();
    Q_INVOKABLE void runLiveDemo();
    Q_INVOKABLE void launchAgentProtected(const QString &agent, const QString &preset = QStringLiteral("vibe"));
    Q_INVOKABLE void verifyAudit();
    Q_INVOKABLE void protectAgent(const QString &agentId);
    Q_INVOKABLE void protectAll();
    Q_INVOKABLE void unprotectAgent(const QString &agentId, const QString &serverName = QString());
    Q_INVOKABLE void excludeAndUnprotectServer(const QString &agentId, const QString &serverName);
    Q_INVOKABLE bool addExcludedServer(const QString &serverName);
    Q_INVOKABLE void removeExcludedServer(const QString &serverName);
    Q_INVOKABLE void allowBlockedItem(const QString &protocol, const QString &rule, const QString &target);
    Q_INVOKABLE void readAuditTail();
    Q_INVOKABLE void resetAuditLogPath();
    Q_INVOKABLE QString displayPath(const QString &path) const;
    Q_INVOKABLE QString invalidExtraHostsNotice(const QString &extraHosts) const;
    Q_INVOKABLE QString buildSafeYoloCommand(
        const QString &agent,
        const QString &preset,
        const QString &mode,
        const QString &extraHosts) const;
    Q_INVOKABLE void copyToClipboard(const QString &text, const QString &label = QStringLiteral("Command"));
    Q_INVOKABLE bool addAllowedDomain(const QString &domain);
    Q_INVOKABLE void removeAllowedDomain(const QString &domain);

signals:
    void engineChanged();
    void scanStateChanged();
    void protectStateChanged();
    void demoChanged();
    void auditChanged();
    void settingsChanged();
    void activeTabChanged();
    void toastTriggered(const QString &message);
    void trayNotificationRequested(const QString &title, const QString &message);
    void initialDataReady();

private:
    static QString pickFontFamily(const QStringList &candidates, const QString &fallback);
    static bool isValidDomain(const QString &domain);
    static bool isValidServerName(const QString &name);
    static bool isValidToolName(const QString &name);
    static QString extractHostFromTarget(const QString &target);
    static QString extractToolFromTarget(const QString &target);
    static bool isSafeExecutableBinary(const QString &path);
    static QString locateNullplaneBinary();
    static QString normalizeAgentId(const QString &hint, const QString &configPath);
    static QString defaultAuditPath();

    void initializeDefaultAgents();
    void loadDemoShowcase();
    void parseScanOutput(const QByteArray &rawJson);
    void protectAllInternal(bool triggeredByAutopilot);
    void beginWatcherSuppression();
    void endWatcherSuppressionSoon();
    void setupConfigWatcher();
    void refreshConfigWatcher();
    void onWatchedConfigChanged(const QString &path);
    void loadSettings();
    void saveSettings() const;
    void checkInitialReady();
    void notifyToast(const QString &message);

    bool m_headlessCaptureMode = false;
    bool m_trayAvailable = false;
    bool m_demoShowcase = false;
    bool m_initialVersionDone = false;
    bool m_initialScanDone = false;
    bool m_initialReadyEmitted = false;

    QString m_displayFontFamily;
    QString m_uiFontFamily;
    QString m_monoFontFamily;

    QString m_binaryPath;
    bool m_binaryFound = false;
    QString m_engineVersion = QStringLiteral("Checking...");
    QString m_engineStatusText = QStringLiteral("Locating local nullplane binary...");

    bool m_scanning = false;
    bool m_scanCompleted = false;
    QString m_lastScanTime = QStringLiteral("Not scanned");
    int m_scanScore = 0;
    QString m_scanGrade = QStringLiteral("--");
    int m_configsScanned = 0;
    int m_serversTotal = 0;
    int m_serversWrapped = 0;
    int m_serversUnwrapped = 0;
    int m_findingsTotal = 0;
    int m_findingsCritical = 0;
    int m_findingsHigh = 0;
    int m_findingsMedium = 0;
    QString m_scanError;
    QVariantList m_agentsModel;
    QVariantList m_findingsModel;

    bool m_protecting = false;
    QString m_protectingAgent;

    bool m_demoRunning = false;
    bool m_demoCompleted = false;
    bool m_demoPassed = false;
    QString m_demoSummary;

    QString m_auditLogPath;
    bool m_auditVerifying = false;
    bool m_auditChecked = false;
    bool m_auditValid = false;
    QString m_auditVerifyState = QStringLiteral("UNVERIFIED");
    QString m_auditStatusText = QStringLiteral("Run offline verification to validate the SHA-256 chain.");
    QVariantList m_auditEvents;
    int m_auditEventCount = 0;
    int m_auditBlockedCount = 0;

    QStringList m_allowedDomains;
    QString m_protectionMode = QStringLiteral("readonly");
    QStringList m_excludedServers;
    QString m_autopilotMode = QStringLiteral("notify");
    bool m_minimizeToTray = true;
    bool m_notifyOnExposure = true;

    bool m_autopilotScanPending = false;
    bool m_suppressWatcherEvents = false;
    QSet<QString> m_lastNotifiedExposedKeys;
    QFileSystemWatcher *m_configWatcher = nullptr;
    QTimer *m_autopilotDebounceTimer = nullptr;
    QTimer *m_watcherCooldownTimer = nullptr;

    int m_activeTab = 0;

    QPointer<QProcess> m_versionProcess;
    QPointer<QProcess> m_scanProcess;
    QPointer<QProcess> m_verifyProcess;
    QPointer<QProcess> m_protectProcess;
    QPointer<QProcess> m_demoProcess;
    QPointer<QProcess> m_allowProcess;
};
