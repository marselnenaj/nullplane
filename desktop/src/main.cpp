#include "NullplaneBridge.h"

#include <QAction>
#include <QApplication>
#include <QCommandLineOption>
#include <QCommandLineParser>
#include <QDir>
#include <QEvent>
#include <QFile>
#include <QFileInfo>
#include <QFontDatabase>
#include <QGuiApplication>
#include <QIcon>
#include <QImage>
#include <QMenu>
#include <QMetaObject>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPainter>
#include <QPainterPath>
#include <QPen>
#include <QPixmap>
#include <QPointer>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQmlNetworkAccessManagerFactory>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QSystemTrayIcon>
#include <QTimer>
#include <QUrl>

#include <algorithm>
#include <cstdio>
#include <functional>
#include <memory>

#ifdef Q_OS_UNIX
#include <sys/stat.h>
#endif

#ifndef NULLPLANE_DESKTOP_VERSION
#define NULLPLANE_DESKTOP_VERSION "0.9.1"
#endif

namespace {

// Mechanically enforces 0 B Cloud Egress inside Qt Quick / QML by aborting every network request.
class FailClosedNetworkReply final : public QNetworkReply {
public:
    FailClosedNetworkReply(
        QNetworkAccessManager::Operation op,
        const QNetworkRequest &req,
        QObject *parent = nullptr)
        : QNetworkReply(parent) {
        setOperation(op);
        setRequest(req);
        setUrl(req.url());
        setError(QNetworkReply::OperationCanceledError,
                 QStringLiteral("Network egress disabled by Nullplane fail-closed policy (0 B Cloud Egress)."));
        open(QIODevice::ReadOnly);
        QMetaObject::invokeMethod(this, [this]() {
            emit errorOccurred(QNetworkReply::OperationCanceledError);
            setFinished(true);
            emit finished();
        }, Qt::QueuedConnection);
    }

    void abort() override {}

protected:
    qint64 readData(char *, qint64) override { return -1; }
};

class FailClosedNetworkAccessManager final : public QNetworkAccessManager {
public:
    using QNetworkAccessManager::QNetworkAccessManager;

protected:
    QNetworkReply *createRequest(
        Operation op,
        const QNetworkRequest &request,
        QIODevice *outgoingData = nullptr) override {
        Q_UNUSED(outgoingData);
        return new FailClosedNetworkReply(op, request, this);
    }
};

class FailClosedNetworkAccessManagerFactory final : public QQmlNetworkAccessManagerFactory {
public:
    QNetworkAccessManager *create(QObject *parent) override {
        return new FailClosedNetworkAccessManager(parent);
    }
};

void drawHorizonShearMark(QPainter &painter, const QColor &upperColor, const QColor &lowerColor) {
    painter.setPen(Qt::NoPen);

    // Upper hemisphere: M10 29.6 A18.5 18.5 0 0 1 47 29.6 Z (center 28.5, 29.6, r=18.5)
    QPainterPath upper;
    upper.moveTo(10.0, 29.6);
    upper.arcTo(QRectF(10.0, 11.1, 37.0, 37.0), 180.0, -180.0);
    upper.closeSubpath();
    painter.setBrush(upperColor);
    painter.drawPath(upper);

    // Lower hemisphere: M54 34.4 A18.5 18.5 0 0 1 17 34.4 Z (center 35.5, 34.4, r=18.5)
    QPainterPath lower;
    lower.moveTo(54.0, 34.4);
    lower.arcTo(QRectF(17.0, 15.9, 37.0, 37.0), 0.0, -180.0);
    lower.closeSubpath();
    painter.setBrush(lowerColor);
    painter.drawPath(lower);
}

QPixmap renderAppIconPixmap(int px) {
    QPixmap pm(px, px);
    pm.fill(Qt::transparent);

    QPainter painter(&pm);
    painter.setRenderHint(QPainter::Antialiasing, true);

    const qreal scale = static_cast<qreal>(px) / 64.0;
    painter.scale(scale, scale);

    // Exact nullplane.dev squircle backing (#07080d, rx=15 on 64x64)
    painter.setPen(Qt::NoPen);
    painter.setBrush(QColor(QStringLiteral("#07080d")));
    painter.drawRoundedRect(QRectF(0.0, 0.0, 64.0, 64.0), 15.0, 15.0);

    // Subtle 1px rim rgba(246, 244, 236, 0.14)
    const qreal rimWidth = std::max(1.0, 1.0 / scale);
    const qreal halfRim = rimWidth * 0.5;
    painter.setBrush(Qt::NoBrush);
    painter.setPen(QPen(QColor(246, 244, 236, 36), rimWidth));
    painter.drawRoundedRect(
        QRectF(halfRim, halfRim, 64.0 - rimWidth, 64.0 - rimWidth),
        std::max(0.0, 15.0 - halfRim),
        std::max(0.0, 15.0 - halfRim));

    // Exact Horizon-Shear mark (#f5f6fa + #3b63ff)
    drawHorizonShearMark(
        painter,
        QColor(QStringLiteral("#f5f6fa")),
        QColor(QStringLiteral("#3b63ff")));

    return pm;
}

QIcon createNullplaneAppIcon() {
    QIcon icon;
    for (const int sz : {16, 22, 24, 32, 48, 64, 128, 256}) {
        icon.addPixmap(renderAppIconPixmap(sz));
    }
    return icon;
}

#ifdef Q_OS_MACOS
QPixmap renderMacTrayTemplatePixmap(int logicalPx, qreal dpr, bool hasExposed) {
    const int physicalPx = static_cast<int>(logicalPx * dpr);
    QPixmap pm(physicalPx, physicalPx);
    pm.setDevicePixelRatio(dpr);
    pm.fill(Qt::transparent);

    QPainter painter(&pm);
    painter.setRenderHint(QPainter::Antialiasing, true);

    const qreal scale = static_cast<qreal>(logicalPx) / 64.0;
    painter.scale(scale, scale);

    // Optically enlarged monochrome template mark for macOS menubar clarity
    painter.save();
    painter.translate(32.0, 32.0);
    painter.scale(1.14, 1.14);
    painter.translate(-32.0, -32.0);
    drawHorizonShearMark(painter, Qt::black, Qt::black);
    painter.restore();

    if (hasExposed) {
        painter.setPen(Qt::NoPen);
        painter.setBrush(Qt::black);
        painter.drawEllipse(QPointF(54.5, 11.5), 5.5, 5.5);
    }

    return pm;
}

QIcon createTrayIcon(bool hasExposed) {
    QIcon icon;
    icon.addPixmap(renderMacTrayTemplatePixmap(18, 2.0, hasExposed));
    icon.addPixmap(renderMacTrayTemplatePixmap(22, 2.0, hasExposed));
    icon.setIsMask(true);
    return icon;
}
#else
QPixmap renderTrayPixmap(int px, bool hasExposed) {
    QPixmap pm(px, px);
    pm.fill(Qt::transparent);

    QPainter painter(&pm);
    painter.setRenderHint(QPainter::Antialiasing, true);

    const qreal scale = static_cast<qreal>(px) / 64.0;
    painter.scale(scale, scale);

    // Rounded obsidian squircle (rx=16 on 64x64) so it stays legible on both light and dark panels
    painter.setPen(Qt::NoPen);
    painter.setBrush(QColor(QStringLiteral("#07080d")));
    painter.drawRoundedRect(QRectF(0.0, 0.0, 64.0, 64.0), 16.0, 16.0);

    // Subtle hairline rim rgba(246, 244, 236, 0.14)
    const qreal rimWidth = std::max(1.0, 1.0 / scale);
    const qreal halfRim = rimWidth * 0.5;
    painter.setBrush(Qt::NoBrush);
    painter.setPen(QPen(QColor(246, 244, 236, 36), rimWidth));
    painter.drawRoundedRect(
        QRectF(halfRim, halfRim, 64.0 - rimWidth, 64.0 - rimWidth),
        std::max(0.0, 16.0 - halfRim),
        std::max(0.0, 16.0 - halfRim));

    // Optically enlarged inner mark (1.06x) for small 16-24px system tray clarity
    painter.save();
    painter.translate(32.0, 32.0);
    painter.scale(1.06, 1.06);
    painter.translate(-32.0, -32.0);
    drawHorizonShearMark(
        painter,
        QColor(QStringLiteral("#f5f6fa")),
        QColor(QStringLiteral("#3b63ff")));
    painter.restore();

    // Crisp Alabaster status dot with #07080d cutout ring when findings are exposed
    if (hasExposed) {
        painter.setPen(Qt::NoPen);
        painter.setBrush(QColor(QStringLiteral("#07080d")));
        painter.drawEllipse(QPointF(51.5, 12.5), 9.5, 9.5);

        painter.setBrush(QColor(QStringLiteral("#f6f4ec")));
        painter.drawEllipse(QPointF(51.5, 12.5), 6.2, 6.2);
    }

    return pm;
}

QIcon createTrayIcon(bool hasExposed) {
    QIcon icon;
    for (const int sz : {16, 22, 24, 32, 48, 64}) {
        icon.addPixmap(renderTrayPixmap(sz, hasExposed));
    }
    return icon;
}
#endif

QString trayStatusSummary(const NullplaneBridge &bridge) {
    if (!bridge.binaryFound()) {
        return QStringLiteral("Nullplane - Engine Missing");
    }
    const int findings = bridge.findingsTotal();
    if (findings > 0) {
        return findings == 1
                   ? QStringLiteral("Nullplane - 1 exposed MCP finding")
                   : QStringLiteral("Nullplane - %1 exposed MCP findings").arg(findings);
    }
    return QStringLiteral("Nullplane - Local Shield Active");
}

void registerEmbeddedFonts() {
    const QStringList files = {
        QStringLiteral("Geist-Variable.ttf"),
        QStringLiteral("GeistMono-Variable.ttf"),
        QStringLiteral("NullplaneDisplay-Regular.ttf"),
    };
    const QStringList prefixes = {
        QStringLiteral(":/qt/qml/Nullplane/Desktop/assets/fonts/"),
        QStringLiteral(":/Nullplane/Desktop/assets/fonts/"),
    };
    for (const QString &f : files) {
        for (const QString &pfx : prefixes) {
            if (QFontDatabase::addApplicationFont(pfx + f) >= 0) {
                break;
            }
        }
    }
}

void raiseMainWindow(const QPointer<QQuickWindow> &window) {
    if (!window) {
        return;
    }
    window->show();
    window->setWindowStates((window->windowStates() & ~Qt::WindowMinimized) | Qt::WindowActive);
    window->raise();
    window->requestActivate();
}

#ifdef Q_OS_MACOS
class MacDockActivateFilter final : public QObject {
public:
    explicit MacDockActivateFilter(const QPointer<QQuickWindow> &window, QObject *parent = nullptr)
        : QObject(parent), m_window(window) {}

protected:
    bool eventFilter(QObject *watched, QEvent *event) override {
        if (event && event->type() == QEvent::ApplicationActivate && m_window && !m_window->isVisible()) {
            raiseMainWindow(m_window);
        }
        return QObject::eventFilter(watched, event);
    }

private:
    QPointer<QQuickWindow> m_window;
};
#endif

bool hasSymlinkComponent(const QString &path) {
    if (path.isEmpty() ||
        path.startsWith(QStringLiteral("\\\\")) ||
        path.startsWith(QStringLiteral("//"))) {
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

} // namespace

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("Nullplane Desktop"));
    app.setApplicationVersion(QStringLiteral(NULLPLANE_DESKTOP_VERSION));
    app.setOrganizationName(QStringLiteral("Nullplane"));
    app.setOrganizationDomain(QStringLiteral("nullplane.dev"));
    QGuiApplication::setDesktopFileName(QStringLiteral("nullplane-desktop"));

    QQuickStyle::setStyle(QStringLiteral("Basic"));
    registerEmbeddedFonts();

    QCommandLineParser parser;
    parser.setApplicationDescription(QStringLiteral("Nullplane Desktop - Local Agent Egress Firewall"));
    parser.addHelpOption();
    parser.addVersionOption();

    const QCommandLineOption screenshotDirOption(
        QStringLiteral("screenshot-dir"),
        QStringLiteral("Render all desktop tabs offscreen into <dir> and exit."),
        QStringLiteral("dir"));
    const QCommandLineOption demoShowcaseOption(
        QStringLiteral("demo-showcase"),
        QStringLiteral("Populate privacy-safe showcase state for visual verification captures."));
    parser.addOption(screenshotDirOption);
    parser.addOption(demoShowcaseOption);
    parser.process(app);

    const QString screenshotDir = parser.value(screenshotDirOption).trimmed();
    const bool captureMode = !screenshotDir.isEmpty();
    const bool demoShowcase = parser.isSet(demoShowcaseOption);

    const QIcon appIcon = createNullplaneAppIcon();
    app.setWindowIcon(appIcon);

    const bool traySupported = !captureMode && QSystemTrayIcon::isSystemTrayAvailable();

    NullplaneBridge bridge(captureMode, traySupported, demoShowcase);

    FailClosedNetworkAccessManagerFactory failClosedNetworkFactory;
    QQmlApplicationEngine engine;
    engine.setNetworkAccessManagerFactory(&failClosedNetworkFactory);
    engine.rootContext()->setContextProperty(QStringLiteral("bridge"), &bridge);

#if QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
    engine.loadFromModule(QStringLiteral("Nullplane.Desktop"), QStringLiteral("Main"));
#else
    engine.load(QUrl(QStringLiteral("qrc:/qt/qml/Nullplane/Desktop/Main.qml")));
    if (engine.rootObjects().isEmpty()) {
        engine.load(QUrl(QStringLiteral("qrc:/Nullplane/Desktop/Main.qml")));
    }
#endif

    if (engine.rootObjects().isEmpty()) {
        std::fprintf(stderr, "error: failed to load Nullplane.Desktop QML root window\n");
        return 1;
    }

    QPointer<QQuickWindow> mainWindow(qobject_cast<QQuickWindow *>(engine.rootObjects().constFirst()));
    if (!mainWindow) {
        std::fprintf(stderr, "error: root QML object is not a QQuickWindow\n");
        return 1;
    }
    mainWindow->setIcon(appIcon);

#ifdef Q_OS_MACOS
    MacDockActivateFilter dockFilter(mainWindow, &app);
    app.installEventFilter(&dockFilter);
#endif

    // Native cross-platform system tray / macOS menubar integration
    std::unique_ptr<QMenu> trayMenu;
    std::unique_ptr<QSystemTrayIcon> trayIcon;
    if (traySupported) {
        app.setQuitOnLastWindowClosed(!bridge.minimizeToTray());
        QObject::connect(&bridge, &NullplaneBridge::settingsChanged, &app, [&app, &bridge]() {
            app.setQuitOnLastWindowClosed(!bridge.minimizeToTray());
        });

        trayMenu = std::make_unique<QMenu>();
        auto *statusHeader = trayMenu->addAction(trayStatusSummary(bridge));
        statusHeader->setEnabled(false);
        trayMenu->addSeparator();

        auto *openAction = trayMenu->addAction(QStringLiteral("Open Nullplane"));
        QObject::connect(openAction, &QAction::triggered, mainWindow, [mainWindow]() {
            raiseMainWindow(mainWindow);
        });

        auto *protectAllAction = trayMenu->addAction(QStringLiteral("Protect All MCPs"));
        QObject::connect(protectAllAction, &QAction::triggered, &bridge, [&bridge, mainWindow]() {
            bridge.setActiveTab(1);
            raiseMainWindow(mainWindow);
            bridge.protectAll();
        });

        auto *auditAction = trayMenu->addAction(QStringLiteral("Run 3s Audit"));
        QObject::connect(auditAction, &QAction::triggered, &bridge, [&bridge, mainWindow]() {
            bridge.setActiveTab(1);
            raiseMainWindow(mainWindow);
            bridge.runScan();
        });

        auto *verifyChainAction = trayMenu->addAction(QStringLiteral("Verify Audit Chain"));
        QObject::connect(verifyChainAction, &QAction::triggered, &bridge, [&bridge, mainWindow]() {
            bridge.setActiveTab(2);
            raiseMainWindow(mainWindow);
            bridge.verifyAudit();
        });

        trayMenu->addSeparator();
        auto *quitAction = trayMenu->addAction(QStringLiteral("Quit"));
        QObject::connect(quitAction, &QAction::triggered, &app, &QCoreApplication::quit);

        trayIcon = std::make_unique<QSystemTrayIcon>(createTrayIcon(bridge.findingsTotal() > 0));
        trayIcon->setToolTip(trayStatusSummary(bridge));
        trayIcon->setContextMenu(trayMenu.get());

        auto updateTrayState = [&bridge, tray = trayIcon.get(), statusHeader]() {
            if (!tray) {
                return;
            }
            const bool hasExposed = bridge.findingsTotal() > 0;
            const QString summary = trayStatusSummary(bridge);
            tray->setIcon(createTrayIcon(hasExposed));
            tray->setToolTip(summary);
            if (statusHeader) {
                statusHeader->setText(summary);
            }
        };

        QObject::connect(&bridge, &NullplaneBridge::scanStateChanged, trayIcon.get(), updateTrayState);
        QObject::connect(&bridge, &NullplaneBridge::engineChanged, trayIcon.get(), updateTrayState);

        QObject::connect(trayIcon.get(), &QSystemTrayIcon::activated, mainWindow,
                         [mainWindow](QSystemTrayIcon::ActivationReason reason) {
            if (!mainWindow) {
                return;
            }
            if (reason == QSystemTrayIcon::Trigger || reason == QSystemTrayIcon::DoubleClick) {
                if (mainWindow->isVisible() && mainWindow->isActive()) {
                    mainWindow->hide();
                } else {
                    raiseMainWindow(mainWindow);
                }
            }
        });

        QObject::connect(&bridge, &NullplaneBridge::trayNotificationRequested, trayIcon.get(),
                         [tray = trayIcon.get()](const QString &title, const QString &body) {
            if (tray && tray->isVisible()) {
                tray->showMessage(title, body, QSystemTrayIcon::NoIcon, 4000);
            }
        });

        trayIcon->show();
    }

    // Offscreen visual QA capture pipeline
    if (captureMode) {
        if (hasSymlinkComponent(screenshotDir)) {
            std::fprintf(stderr, "error: refused symlink or unsafe screenshot directory: %s\n",
                         screenshotDir.toUtf8().constData());
            return 1;
        }

        QDir outDir(screenshotDir);
        const bool existedBefore = outDir.exists();
        if (!existedBefore && !outDir.mkpath(QStringLiteral("."))) {
            std::fprintf(stderr, "error: unable to create screenshot directory: %s\n",
                         screenshotDir.toUtf8().constData());
            return 1;
        }
        if (hasSymlinkComponent(outDir.absolutePath())) {
            std::fprintf(stderr, "error: screenshot directory resolved through a symlink: %s\n",
                         screenshotDir.toUtf8().constData());
            return 1;
        }
#ifdef Q_OS_UNIX
        if (!existedBefore) {
            ::chmod(QFile::encodeName(outDir.absolutePath()).constData(), 0700);
        }
#endif

        mainWindow->setWidth(1160);
        mainWindow->setHeight(760);
        mainWindow->show();

        const QStringList filenames = {
            QStringLiteral("tab-0-shield.png"),
            QStringLiteral("tab-1-agents.png"),
            QStringLiteral("tab-2-recorder.png"),
            QStringLiteral("tab-3-settings.png"),
        };

        auto captureStarted = std::make_shared<bool>(false);
        auto currentIndex = std::make_shared<int>(0);
        auto captureNext = std::make_shared<std::function<void()>>();
        const std::weak_ptr<std::function<void()>> weakCaptureNext = captureNext;

        *captureNext = [&app, &bridge, mainWindow, outDir, filenames, currentIndex, weakCaptureNext]() {
            auto strongNext = weakCaptureNext.lock();
            if (!mainWindow || *currentIndex >= filenames.size()) {
                if (strongNext) {
                    *strongNext = nullptr;
                }
                app.exit(mainWindow ? 0 : 1);
                return;
            }

            const int tabIdx = *currentIndex;
            bridge.setActiveTab(tabIdx);
            mainWindow->requestUpdate();

            QTimer::singleShot(180, mainWindow, [&app, mainWindow, outDir, filenames, tabIdx, currentIndex, weakCaptureNext]() {
                auto strongInner = weakCaptureNext.lock();
                if (!mainWindow) {
                    if (strongInner) {
                        *strongInner = nullptr;
                    }
                    app.exit(1);
                    return;
                }

                const QString targetPath = outDir.filePath(filenames.at(tabIdx));
                if (QFileInfo(targetPath).isSymLink() || hasSymlinkComponent(targetPath)) {
                    std::fprintf(stderr, "error: refused symlink screenshot target %s\n",
                                 targetPath.toUtf8().constData());
                    if (strongInner) {
                        *strongInner = nullptr;
                    }
                    app.exit(2);
                    return;
                }

                const QImage frame = mainWindow->grabWindow();
                if (frame.isNull() || !frame.save(targetPath, "PNG")) {
                    std::fprintf(stderr, "error: failed to save screenshot %s\n",
                                 targetPath.toUtf8().constData());
                    if (strongInner) {
                        *strongInner = nullptr;
                    }
                    app.exit(2);
                    return;
                }
#ifdef Q_OS_UNIX
                ::chmod(QFile::encodeName(targetPath).constData(), 0600);
#endif
                const QFileInfo fi(targetPath);
                std::fprintf(stdout, "captured: %s (%dx%d, %lld bytes)\n",
                             targetPath.toUtf8().constData(),
                             frame.width(),
                             frame.height(),
                             static_cast<long long>(fi.size()));
                std::fflush(stdout);

                *currentIndex = tabIdx + 1;
                if (strongInner && *strongInner) {
                    (*strongInner)();
                }
            });
        };

        auto beginCapture = [captureStarted, captureNext]() {
            if (*captureStarted) {
                return;
            }
            *captureStarted = true;
            if (captureNext && *captureNext) {
                (*captureNext)();
            }
        };

        QObject::connect(&bridge, &NullplaneBridge::initialDataReady, mainWindow, beginCapture);
        if (demoShowcase || bridge.initialSyncReady()) {
            QTimer::singleShot(250, mainWindow, beginCapture);
        } else {
            // Fallback ceiling if local binary is slow or absent
            QTimer::singleShot(4500, mainWindow, beginCapture);
        }
    }

    return app.exec();
}
