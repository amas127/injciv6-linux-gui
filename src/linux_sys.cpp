#include "linux_sys.h"

#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QProcessEnvironment>
#include <QRegularExpression>
#include <QStandardPaths>

namespace icv6_linux {

namespace {

QMap<QString, QString> readProcEnviron(uint32_t pid) {
    QMap<QString, QString> env;
    QFile f(QString("/proc/%1/environ").arg(pid));
    if (!f.open(QIODevice::ReadOnly)) return env;
    QByteArray raw = f.readAll();
    const auto entries = raw.split('\0');
    for (const auto &e : entries) {
        int eq = e.indexOf('=');
        if (eq > 0) {
            env.insert(QString::fromUtf8(e.left(eq)), QString::fromUtf8(e.mid(eq + 1)));
        }
    }
    return env;
}

QStringList readProcCmdline(uint32_t pid) {
    QFile f(QString("/proc/%1/cmdline").arg(pid));
    if (!f.open(QIODevice::ReadOnly)) return {};
    QByteArray raw = f.readAll();
    QStringList out;
    for (const auto &part : raw.split('\0')) {
        if (!part.isEmpty()) out.push_back(QString::fromUtf8(part));
    }
    return out;
}

QString translateWinePath(const QString &winPath, const QString &winePrefix) {
    QString p = winPath;
    p.replace('\\', '/');
    if (p.startsWith('/')) return p;
    if (p.size() >= 3 && p[1] == ':' && p[2] == '/') {
        QChar drv = p[0].toLower();
        if (drv == 'z') return p.mid(2);
        if (!winePrefix.isEmpty()) {
            return QDir(winePrefix).filePath(QString("dosdevices/%1:/%2").arg(drv, p.mid(3)));
        }
    }
    return QString();
}

// Search ONLY trusted system directories (never user $PATH) for privileged binaries.
QString findSystemBinary(const char *name) {
    static const char *kDirs[] = {"/usr/bin", "/usr/sbin", "/bin", "/sbin"};
    for (const char *d : kDirs) {
        QString p = QDir(QString::fromLatin1(d)).filePath(QString::fromLatin1(name));
        QFileInfo fi(p);
        if (fi.exists() && fi.isFile() && fi.isExecutable()) return p;
    }
    return QString();
}

QString findProtonFromToolPaths(const QString &toolPaths) {
    if (toolPaths.isEmpty()) return QString();
    const auto parts = toolPaths.split(':', Qt::SkipEmptyParts);
    for (const auto &p : parts) {
        if (QFileInfo::exists(QDir(p).filePath("proton"))) return p;
    }
    return QString();
}

QString findSniperEntry(const QString &toolPaths, const QString &steamRoot) {
    const auto parts = toolPaths.split(':', Qt::SkipEmptyParts);
    for (const auto &p : parts) {
        QString ep = QDir(p).filePath("_v2-entry-point");
        if (QFileInfo::exists(ep)) return ep;
    }
    QStringList roots;
    if (!steamRoot.isEmpty()) roots.push_back(steamRoot);
    roots << (QDir::homePath() + "/.local/share/Steam")
          << (QDir::homePath() + "/.steam/steam")
          << (QDir::homePath() + "/.steam/root");
    for (const auto &r : roots) {
        QString ep = QDir(r).filePath("steamapps/common/SteamLinuxRuntime_sniper/_v2-entry-point");
        if (QFileInfo::exists(ep)) return ep;
    }
    return QString();
}

QString findAnyInstalledProton(const QString &steamRoot) {
    QStringList roots;
    if (!steamRoot.isEmpty()) roots.push_back(steamRoot);
    roots << (QDir::homePath() + "/.local/share/Steam")
          << (QDir::homePath() + "/.steam/steam")
          << (QDir::homePath() + "/.steam/root")
          << (QDir::homePath() + "/.var/app/com.valvesoftware.Steam/.local/share/Steam");

    // Prefer Proton-GE / custom compatibility tools in compatibilitytools.d first
    for (const auto &r : roots) {
        QDir compat(QDir(r).filePath("compatibilitytools.d"));
        if (!compat.exists()) continue;
        const auto entries = compat.entryList(QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name | QDir::Reversed);
        for (const auto &e : entries) {
            QString cand = compat.filePath(e);
            if (QFileInfo::exists(QDir(cand).filePath("proton"))) return cand;
        }
    }
    for (const auto &r : roots) {
        QDir common(QDir(r).filePath("steamapps/common"));
        if (!common.exists()) continue;
        const auto entries = common.entryList({"Proton*"}, QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name | QDir::Reversed);
        for (const auto &e : entries) {
            QString cand = common.filePath(e);
            if (QFileInfo::exists(QDir(cand).filePath("proton"))) return cand;
        }
    }
    return QString();
}

bool runCmd(const QString &program, const QStringList &args, QString *stdoutOut = nullptr,
            QString *stderrOut = nullptr, int timeoutMs = 8000, int *exitCodeOut = nullptr,
            const std::atomic<bool> *cancel = nullptr) {
    QProcess p;
    p.start(program, args);
    if (!p.waitForStarted(3000)) {
        if (stderrOut) *stderrOut = p.errorString();
        return false;
    }
    QElapsedTimer timer;
    timer.start();
    while (!p.waitForFinished(100)) {
        if (cancel && cancel->load()) {
            p.kill();
            p.waitForFinished(1000);
            if (stderrOut) *stderrOut = "Cancelled";
            return false;
        }
        if (timer.elapsed() >= timeoutMs) {
            p.kill();
            p.waitForFinished(1000);
            if (stderrOut) *stderrOut = "Command timed out";
            return false;
        }
    }
    if (stdoutOut) *stdoutOut = QString::fromUtf8(p.readAllStandardOutput());
    if (stderrOut) *stderrOut = QString::fromUtf8(p.readAllStandardError());
    if (exitCodeOut) *exitCodeOut = p.exitCode();
    return p.exitStatus() == QProcess::NormalExit && p.exitCode() == 0;
}

bool isUfwEnabledInConfig() {
    QFile f("/etc/ufw/ufw.conf");
    if (!f.open(QIODevice::ReadOnly)) return false;
    const QByteArray raw = f.readAll();
    for (const QByteArray &rawLine : raw.split('\n')) {
        QString line = QString::fromUtf8(rawLine).trimmed();
        if (line.isEmpty() || line.startsWith('#')) continue;
        if (line.compare("ENABLED=yes", Qt::CaseInsensitive) == 0) return true;
    }
    return false;
}

} // namespace

void inspectProcMaps(uint32_t pid, const QString &exeNameLower, QString &exeLinuxPathOut, bool &dllLoadedOut,
                     bool &ws2LoadedOut, bool &hasWineImageOut) {
    exeLinuxPathOut.clear();
    dllLoadedOut = false;
    ws2LoadedOut = false;
    hasWineImageOut = false;
    QFile f(QString("/proc/%1/maps").arg(pid));
    if (!f.open(QIODevice::ReadOnly)) return;
    // procfs files report st_size == 0, so QTextStream::atEnd() returns true immediately.
    // Use readAll() to read until actual EOF.
    const QByteArray raw = f.readAll();
    for (const QByteArray &rawLine : raw.split('\n')) {
        int slash = rawLine.indexOf('/');
        if (slash < 0) continue;
        QString path = QString::fromUtf8(rawLine.mid(slash)).trimmed();
        if (path.endsWith(" (deleted)")) path.chop(10);
        QString lo = QFileInfo(path).fileName().toLower();
        if (lo == "hookdll64.dll") dllLoadedOut = true;
        if (lo == "ws2_32.dll" || lo == "ws2_32.so") ws2LoadedOut = true;
        if (lo == "ntdll.dll" || lo == "ntdll.so" || lo == "kernel32.dll" || lo == "wine64-preloader" ||
            lo == "wine-preloader") {
            hasWineImageOut = true;
        }
        if (exeLinuxPathOut.isEmpty() && lo == exeNameLower) exeLinuxPathOut = path;
    }
}

QString Civ6Process::kindLabel() const {
    QString lo = exeName.toLower();
    if (lo == "civilizationvi_dx12.exe") return "DX12";
    if (lo == "civilizationvi.exe") return "DX11";
    return "Custom";
}

QString Civ6Process::protonName() const {
    if (!protonDir.isEmpty()) return QFileInfo(protonDir).fileName();
    if (!wineLoader.isEmpty()) return QFileInfo(wineLoader).fileName();
    return QString();
}

QStringList defaultGameExes() {
    return {"CivilizationVI_DX12.exe", "CivilizationVI.exe"};
}

bool matchCiv6Cmdline(const QStringList &cmd, const QStringList &wantedExes, QString &matchedExeOut,
                      QString &matchedRawPathOut) {
    matchedExeOut.clear();
    matchedRawPathOut.clear();
    if (cmd.isEmpty()) return false;

    auto matchArg = [&](const QString &arg) -> bool {
        QString norm = arg;
        norm.replace('\\', '/');
        QString base = norm.section('/', -1);
        for (const auto &w : wantedExes) {
            if (base.compare(w, Qt::CaseInsensitive) == 0) {
                matchedExeOut = w;
                matchedRawPathOut = arg;
                return true;
            }
        }
        return false;
    };

    // Case 1: argv[0] itself is the Windows executable (standard Wine/Proton process cmdline)
    if (matchArg(cmd.first())) return true;

    // Case 2: argv[0] is wine/wine64/wine-preloader and the executable is its first non-option argument
    // (skipping an intermediate wine/wine64 binary when invoked via wine64-preloader)
    QString argv0Base = cmd.first();
    argv0Base.replace('\\', '/');
    argv0Base = argv0Base.section('/', -1).toLower();
    if (argv0Base == "wine" || argv0Base == "wine64" || argv0Base == "wine-preloader" ||
        argv0Base == "wine64-preloader") {
        for (int i = 1; i < cmd.size(); ++i) {
            if (cmd[i].startsWith('-')) continue;
            QString argBase = cmd[i];
            argBase.replace('\\', '/');
            argBase = argBase.section('/', -1).toLower();
            if ((argv0Base == "wine-preloader" || argv0Base == "wine64-preloader") &&
                (argBase == "wine" || argBase == "wine64")) {
                continue;
            }
            return matchArg(cmd[i]);
        }
    }
    return false;
}

bool parseUfwStatusAllowPorts(const QString &statusOut) {
    if (!statusOut.contains("Status: active", Qt::CaseInsensitive)) return false;
    static const QRegularExpression reGame(R"(^\s*62056/udp(?:\s+\(v6\))?\s+ALLOW\s+IN\b)",
                                           QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression reLobby(R"(^\s*62900:62999/udp(?:\s+\(v6\))?\s+ALLOW\s+IN\b)",
                                            QRegularExpression::CaseInsensitiveOption);
    bool hasGame = false;
    bool hasLobby = false;
    for (const QString &line : statusOut.split('\n')) {
        if (line.contains("DENY", Qt::CaseInsensitive) || line.contains("REJECT", Qt::CaseInsensitive)) continue;
        if (reGame.match(line).hasMatch()) hasGame = true;
        if (reLobby.match(line).hasMatch()) hasLobby = true;
    }
    return hasGame && hasLobby;
}

bool shouldInheritWineEnvVar(const QString &key) {
    // Exclude per-process Wine loader/bootstrap variables that remain visible in
    // /proc/<pid>/environ from initial execve() (e.g. WINESERVERSOCKET carries an
    // inherited FD number that is invalid in a newly spawned process).
    if (key == "WINESERVERSOCKET" || key == "WINEPRELOADRESERVE" || key == "WINELOADERNOEXEC") {
        return false;
    }
    return key.startsWith("WINE") || key.startsWith("PROTON_") || key.startsWith("STEAM_COMPAT_") ||
           key == "SteamAppId" || key == "SteamGameId";
}

bool isInjectorBusinessFailure(const QString &combinedOut) {
    return combinedOut.contains("Inject failed", Qt::CaseInsensitive) ||
           combinedOut.contains("Unload failed", Qt::CaseInsensitive) ||
           combinedOut.contains("Can not find DLL", Qt::CaseInsensitive) ||
           combinedOut.contains("Can not get module path", Qt::CaseInsensitive) ||
           combinedOut.contains("not a valid PID", Qt::CaseInsensitive) ||
           combinedOut.contains("Unknown option", Qt::CaseInsensitive);
}

Civ6Process findCiv6Process(const QStringList &exeNames) {
    QStringList wanted;
    for (QString n : exeNames) {
        n = n.trimmed();
        if (n.isEmpty()) continue;
        if (!n.toLower().endsWith(".exe")) n += ".exe";
        if (!wanted.contains(n, Qt::CaseInsensitive)) wanted.push_back(n);
    }
    if (wanted.isEmpty()) wanted = defaultGameExes();

    QMap<QString, Civ6Process> matches;
    QDir procDir("/proc");
    const auto entries = procDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot);
    for (const auto &entry : entries) {
        bool ok = false;
        uint32_t pid = entry.toUInt(&ok);
        if (!ok || pid == 0) continue;

        QStringList cmd = readProcCmdline(pid);
        QString matchedExe;
        QString matchedRawPath;
        if (!matchCiv6Cmdline(cmd, wanted, matchedExe, matchedRawPath)) continue;

        Civ6Process cp;
        cp.linuxPid = pid;
        cp.exeName = matchedExe;

        bool hasWineImg = false;
        inspectProcMaps(pid, matchedExe.toLower(), cp.exeLinuxPath, cp.dllLoaded, cp.ws2Loaded, hasWineImg);
        cp.exeMapped = !cp.exeLinuxPath.isEmpty();

        // Confirm via /proc/<pid>/maps that this is an actual Wine/Proton game process,
        // not an outer wrapper script or unrelated process.
        if (!cp.exeMapped && !hasWineImg) continue;

        cp.wineEnv = readProcEnviron(pid);
        cp.winePrefix = cp.wineEnv.value("WINEPREFIX");
        cp.compatDataPath = cp.wineEnv.value("STEAM_COMPAT_DATA_PATH");
        cp.steamClientPath = cp.wineEnv.value("STEAM_COMPAT_CLIENT_INSTALL_PATH");
        cp.steamAppId = cp.wineEnv.value("SteamAppId");
        if (cp.steamAppId.isEmpty()) cp.steamAppId = cp.wineEnv.value("STEAM_COMPAT_APP_ID");
        cp.wineLoader = cp.wineEnv.value("WINELOADER");
        const QString toolPaths = cp.wineEnv.value("STEAM_COMPAT_TOOL_PATHS");
        cp.protonDir = findProtonFromToolPaths(toolPaths);
        if (cp.winePrefix.isEmpty() && !cp.compatDataPath.isEmpty()) {
            cp.winePrefix = QDir(cp.compatDataPath).filePath("pfx");
        }
        if (cp.protonDir.isEmpty() && !cp.wineLoader.isEmpty()) {
            // <proton>/files/bin/wine(64) -> <proton>
            QDir d(QFileInfo(cp.wineLoader).absolutePath());
            if (d.cdUp() && d.cdUp() && QFileInfo::exists(d.filePath("proton"))) {
                cp.protonDir = d.absolutePath();
            }
        }
        cp.sniperEntry = findSniperEntry(toolPaths, cp.steamClientPath);

        if (cp.exeLinuxPath.isEmpty()) {
            QString tr = translateWinePath(matchedRawPath, cp.winePrefix);
            if (!tr.isEmpty() && QFileInfo::exists(tr)) cp.exeLinuxPath = tr;
        }
        if (!cp.exeLinuxPath.isEmpty()) {
            cp.gameDir = QFileInfo(cp.exeLinuxPath).absolutePath();
        } else {
            QString cwd = QFileInfo(QString("/proc/%1/cwd").arg(pid)).symLinkTarget();
            if (!cwd.isEmpty() && QFileInfo::exists(QDir(cwd).filePath(matchedExe))) {
                cp.gameDir = cwd;
                cp.exeLinuxPath = QDir(cwd).filePath(matchedExe);
            }
        }

        QString key = matchedExe.toLower();
        // Prefer candidate with exeMapped == true (real game process over any shim)
        if (!matches.contains(key) || (cp.exeMapped && !matches.value(key).exeMapped)) {
            matches.insert(key, cp);
        }
    }

    for (const auto &w : wanted) {
        QString key = w.toLower();
        if (matches.contains(key)) return matches.value(key);
    }
    return Civ6Process{};
}

QStringList discoverSteamCiv6Dirs() {
    QStringList steamRoots = {
        QDir::homePath() + "/.local/share/Steam",
        QDir::homePath() + "/.steam/steam",
        QDir::homePath() + "/.steam/root",
        QDir::homePath() + "/.var/app/com.valvesoftware.Steam/.local/share/Steam",
    };

    QStringList libraries;
    static const QRegularExpression pathRe(R"VDF("path"\s+"([^"]+)")VDF");

    for (const auto &root : steamRoots) {
        QDir r(root);
        if (!r.exists()) continue;
        QString canon = r.canonicalPath();
        if (!libraries.contains(canon)) libraries.push_back(canon);

        QFile vdf(r.filePath("steamapps/libraryfolders.vdf"));
        if (vdf.open(QIODevice::ReadOnly)) {
            QString txt = QString::fromUtf8(vdf.readAll());
            auto it = pathRe.globalMatch(txt);
            while (it.hasNext()) {
                QString lib = it.next().captured(1);
                lib.replace("\\\\", "/");
                QDir ld(lib);
                if (ld.exists()) {
                    QString c = ld.canonicalPath();
                    if (!libraries.contains(c)) libraries.push_back(c);
                }
            }
        }
    }

    QStringList found;
    const QStringList relPaths = {
        "steamapps/common/Sid Meier's Civilization VI/Base/Binaries/Win64Steam",
        "steamapps/common/Sid Meier's Civilization VI/Base/Binaries/Win64EOS",
    };
    for (const auto &lib : libraries) {
        for (const auto &rel : relPaths) {
            QString d = QDir(lib).filePath(rel);
            if (QDir(d).exists() && !found.contains(d)) found.push_back(d);
        }
    }
    return found;
}

QString locateBinAsset(const QString &filename, const QString &overrideDir) {
    QStringList candidates;
    if (!overrideDir.isEmpty()) candidates.push_back(QDir(overrideDir).filePath(filename));
    const QString appDir = QCoreApplication::applicationDirPath();
    candidates.push_back(QDir(appDir).filePath(filename));
    candidates.push_back(QDir(appDir).filePath("../bin/" + filename));
    candidates.push_back(QDir(appDir).filePath("../../bin/" + filename));
    candidates.push_back(QDir::current().filePath("bin/" + filename));

    for (const auto &c : candidates) {
        QFileInfo fi(c);
        if (fi.exists() && fi.isFile()) return fi.canonicalFilePath();
    }
    return QString();
}

bool runProtonInjector(const Civ6Process &proc, const QString &dllDirOverride, bool unload, QString *outLog,
                       QString *errOut, const std::atomic<bool> *cancel) {
    if (!proc.valid()) {
        if (errOut) *errOut = "Civilization VI process is not running";
        return false;
    }

    QString injector = locateBinAsset("injector64.exe", dllDirOverride);
    QString dll = locateBinAsset("hookdll64.dll", dllDirOverride);
    if (injector.isEmpty() || dll.isEmpty()) {
        if (errOut) {
            *errOut = "Missing hookdll64.dll or injector64.exe. Install the x86_64 MinGW-w64 cross-compiler "
                      "(x86_64-w64-mingw32-g++) and run `make core`, or copy the Windows v0.4.0 binaries into `bin/` "
                      "(see README.md).";
        }
        return false;
    }
    if (QFileInfo(injector).absolutePath() != QFileInfo(dll).absolutePath()) {
        if (errOut) *errOut = "injector64.exe and hookdll64.dll must be in the same directory";
        return false;
    }

    const QString flag = QString(unload ? "-ux=%1" : "-x=%1").arg(proc.exeName);
    QString protonDir = proc.protonDir;
    if (protonDir.isEmpty()) protonDir = findAnyInstalledProton(proc.steamClientPath);

    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    // Defensively strip per-process Wine loader variables in case the GUI itself inherited any.
    env.remove("WINESERVERSOCKET");
    env.remove("WINEPRELOADRESERVE");
    env.remove("WINELOADERNOEXEC");
    // Preserve Wine/Proton/Steam config vars from the running Civ6 process
    // (including NTSYNC/FSYNC/ESYNC) so wineserver matches, while skipping per-process vars.
    for (auto it = proc.wineEnv.begin(); it != proc.wineEnv.end(); ++it) {
        const QString &k = it.key();
        if (shouldInheritWineEnvVar(k)) {
            env.insert(k, it.value());
        }
    }
    if (!proc.winePrefix.isEmpty()) env.insert("WINEPREFIX", proc.winePrefix);
    if (!proc.compatDataPath.isEmpty()) env.insert("STEAM_COMPAT_DATA_PATH", proc.compatDataPath);
    if (!proc.steamClientPath.isEmpty()) env.insert("STEAM_COMPAT_CLIENT_INSTALL_PATH", proc.steamClientPath);

    struct Runner {
        QString label;
        QString program;
        QStringList args;
    };
    QVector<Runner> runners;

    const QString protonBin = protonDir.isEmpty() ? QString() : QDir(protonDir).filePath("proton");
    const bool hasProton = !protonBin.isEmpty() && QFileInfo::exists(protonBin) && !proc.compatDataPath.isEmpty();

    // 1. Steam Linux Runtime 3.0 (sniper) + Proton-GE/Proton runinprefix (matches Steam container)
    if (hasProton && !proc.sniperEntry.isEmpty() && QFileInfo::exists(proc.sniperEntry)) {
        runners.push_back({
            "SteamLinuxRuntime + " + QFileInfo(protonDir).fileName(),
            proc.sniperEntry,
            {"--verb=runinprefix", "--", protonBin, "runinprefix", injector, flag},
        });
    }
    // 2. Direct Proton-GE/Proton runinprefix (Lutris / Heroic / umu / non-containerized)
    if (hasProton) {
        runners.push_back({
            QFileInfo(protonDir).fileName() + " runinprefix",
            protonBin,
            {"runinprefix", injector, flag},
        });
    }
    // 3. protontricks-launch (if installed)
    const QString ptLaunch = QStandardPaths::findExecutable("protontricks-launch");
    if (!ptLaunch.isEmpty() && !proc.steamAppId.isEmpty()) {
        runners.push_back({
            "protontricks-launch",
            ptLaunch,
            {"--appid", proc.steamAppId, injector, flag},
        });
    }
    // 4. Direct Proton wine / wine64 loader from the running process (handles GE-Proton WoW64 `wine`)
    if (!proc.wineLoader.isEmpty() && QFileInfo::exists(proc.wineLoader) && !proc.winePrefix.isEmpty()) {
        runners.push_back({
            "WINELOADER",
            proc.wineLoader,
            {injector, flag},
        });
    } else if (!protonDir.isEmpty() && !proc.winePrefix.isEmpty()) {
        for (const char *bin : {"files/bin/wine", "files/bin/wine64"}) {
            QString w = QDir(protonDir).filePath(bin);
            if (QFileInfo::exists(w)) {
                runners.push_back({QFileInfo(protonDir).fileName() + " " + QFileInfo(w).fileName(), w, {injector, flag}});
                break;
            }
        }
    }
    // 5. Fallback to system wine64 / wine
    if (runners.isEmpty()) {
        QString wine = QStandardPaths::findExecutable("wine64");
        if (wine.isEmpty()) wine = QStandardPaths::findExecutable("wine");
        if (!wine.isEmpty()) runners.push_back({"system wine", wine, {injector, flag}});
    }

    if (runners.isEmpty()) {
        if (errOut) {
            *errOut = "Cannot find Proton-GE / Proton / Wine binary for the running Civ6 prefix.";
        }
        return false;
    }

    QString lastErr;
    for (const auto &r : runners) {
        if (cancel && cancel->load()) {
            if (errOut) *errOut = "Cancelled";
            return false;
        }
        QProcess p;
        p.setProcessEnvironment(env);
        p.start(r.program, r.args);
        if (!p.waitForStarted(5000)) {
            lastErr = QString("[%1] failed to start: %2").arg(r.label, p.errorString());
            continue;
        }
        QElapsedTimer timer;
        timer.start();
        bool timedOut = false;
        while (!p.waitForFinished(100)) {
            if (cancel && cancel->load()) {
                p.kill();
                p.waitForFinished(1000);
                if (errOut) *errOut = "Cancelled";
                return false;
            }
            if (timer.elapsed() >= 25000) {
                p.kill();
                p.waitForFinished(1000);
                lastErr = QString("[%1] timed out after 25s").arg(r.label);
                timedOut = true;
                break;
            }
        }
        if (timedOut) continue;

        QString combined = (QString::fromUtf8(p.readAllStandardOutput()) + "\n" +
                            QString::fromUtf8(p.readAllStandardError())).trimmed();
        if (outLog) *outLog = combined;
        if (p.exitStatus() == QProcess::NormalExit && p.exitCode() == 0) {
            return true;
        }
        lastErr = QString("[%1] exit %2: %3")
                      .arg(r.label)
                      .arg(p.exitCode())
                      .arg(combined.isEmpty() ? "(no output)" : combined);

        // If injector64.exe already ran inside the right prefix and reported a real
        // injection/unload error, do NOT fall back to non-containerized proton/wine
        // (which could spawn a conflicting wineserver and hide the true error).
        if (isInjectorBusinessFailure(combined)) {
            break;
        }
    }

    if (errOut) *errOut = lastErr;
    return false;
}

FirewallStatus checkLinuxFirewall(const std::atomic<bool> *cancel) {
    FirewallStatus st;
    const QString fwCmd = findSystemBinary("firewall-cmd");
    if (!fwCmd.isEmpty()) {
        QString out;
        if (runCmd(fwCmd, {"--state"}, &out, nullptr, 5000, nullptr, cancel)) {
            st.backend = FirewallBackend::Firewalld;
            st.active = out.trimmed() == "running";
            if (st.active) {
                bool p1 = runCmd(fwCmd, {"--query-port=62056/udp"}, nullptr, nullptr, 5000, nullptr, cancel);
                bool p2 = runCmd(fwCmd, {"--query-port=62900-62999/udp"}, nullptr, nullptr, 5000, nullptr, cancel);
                st.portsOpen = p1 && p2;
                st.summary = st.portsOpen ? "firewalld: Open (UDP 62056, 62900-62999)"
                                          : "firewalld: Blocked / Not configured";
                return st;
            }
        }
    }

    const QString ufw = findSystemBinary("ufw");
    if (!ufw.isEmpty()) {
        QString out, err;
        if (runCmd(ufw, {"status"}, &out, &err, 5000, nullptr, cancel)) {
            st.backend = FirewallBackend::Ufw;
            st.active = out.contains("Status: active", Qt::CaseInsensitive);
            st.portsOpen = parseUfwStatusAllowPorts(out);
            st.summary = st.active ? (st.portsOpen ? "ufw: Open (ALLOW IN 62056, 62900:62999/udp)"
                                                   : "ufw: Blocked / Not configured")
                                   : "ufw: Inactive";
            return st;
        }
        // Non-root `ufw status` exits non-zero on Ubuntu/Debian. Check config / systemd
        // so we never falsely report green "Not blocking" when ufw is actually active.
        bool enabled = isUfwEnabledInConfig();
        if (!enabled) {
            const QString systemctl = findSystemBinary("systemctl");
            QString sysOut;
            if (!systemctl.isEmpty() && runCmd(systemctl, {"is-active", "ufw"}, &sysOut, nullptr, 3000, nullptr, cancel)) {
                enabled = (sysOut.trimmed() == "active");
            }
        }
        if (enabled) {
            st.backend = FirewallBackend::Ufw;
            st.active = true;
            st.portsOpen = false;
            st.rulesUnknown = true;
            st.summary = "ufw: Active (root required to inspect rules)";
            return st;
        }
    }

    st.backend = FirewallBackend::None;
    st.active = false;
    st.portsOpen = true;
    st.summary = "No active firewalld/ufw detected";
    return st;
}

bool setLinuxFirewallPorts(bool allow, QString *errOut, const std::atomic<bool> *cancel) {
    const QString pkexec = findSystemBinary("pkexec");
    if (pkexec.isEmpty()) {
        if (errOut) *errOut = "pkexec not found in system paths; please open UDP 62056 and 62900-62999 manually";
        return false;
    }

    FirewallStatus st = checkLinuxFirewall(cancel);
    if (st.backend == FirewallBackend::Firewalld && st.active) {
        const QString fwCmd = findSystemBinary("firewall-cmd");
        if (fwCmd.isEmpty()) {
            if (errOut) *errOut = "firewall-cmd not found in trusted system paths";
            return false;
        }
        const QString op = allow ? "--add-port=" : "--remove-port=";
        QString err;
        int code = 0;
        // Invoke pkexec directly with fixed system binary + literal args (no /bin/sh -c)
        if (!runCmd(pkexec, {fwCmd, op + "62056/udp", op + "62900-62999/udp"}, nullptr, &err, 30000, &code, cancel)) {
            if (errOut) {
                if (code == 126 || code == 127) *errOut = "Authentication cancelled";
                else *errOut = QString("firewall-cmd failed: %1").arg(err.trimmed());
            }
            return false;
        }
        if (!runCmd(pkexec, {fwCmd, "--permanent", op + "62056/udp", op + "62900-62999/udp"}, nullptr, &err, 30000,
                    &code, cancel)) {
            if (errOut) {
                if (code == 126 || code == 127) *errOut = "Runtime rule updated; permanent rule cancelled";
                else *errOut = QString("firewall-cmd --permanent failed: %1").arg(err.trimmed());
            }
            return false;
        }
        return true;
    }

    if (st.backend == FirewallBackend::Ufw && st.active) {
        const QString ufw = findSystemBinary("ufw");
        if (ufw.isEmpty()) {
            if (errOut) *errOut = "ufw not found in trusted system paths";
            return false;
        }
        QStringList args1 = allow ? QStringList{ufw, "allow", "62056/udp"}
                                  : QStringList{ufw, "delete", "allow", "62056/udp"};
        QStringList args2 = allow ? QStringList{ufw, "allow", "62900:62999/udp"}
                                  : QStringList{ufw, "delete", "allow", "62900:62999/udp"};
        QString err;
        int code = 0;
        if (!runCmd(pkexec, args1, nullptr, &err, 30000, &code, cancel) ||
            !runCmd(pkexec, args2, nullptr, &err, 30000, &code, cancel)) {
            if (errOut) *errOut = (code == 126 || code == 127) ? "Authentication cancelled" : err.trimmed();
            return false;
        }
        return true;
    }

    if (errOut) *errOut = "No active firewalld or ufw service detected";
    return false;
}

bool openDesktopPath(const QString &path) {
    if (path.isEmpty()) return false;
    return QProcess::startDetached("xdg-open", {path});
}

} // namespace icv6_linux
