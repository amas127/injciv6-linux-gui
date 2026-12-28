#include "config_ipc.h"
#include "i18n.h"
#include "linux_sys.h"
#include "net_utils.h"

#include <QCoreApplication>
#include <QFile>
#include <QFileInfo>
#include <QTemporaryDir>

#include <arpa/inet.h>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <sys/socket.h>
#include <unistd.h>

using namespace icv6_linux;

#define CHECK(expr)                                                                                   \
    do {                                                                                              \
        if (!(expr)) {                                                                                \
            std::cerr << "[FAIL] " << __FILE__ << ":" << __LINE__ << ": " << #expr << std::endl;      \
            std::exit(1);                                                                             \
        }                                                                                             \
    } while (0)

static void testShareCodes() {
    QHostAddress v4("203.0.113.42");
    QString code4 = encodeShareCode(v4);
    CHECK(code4.startsWith("ICV6-"));
    QHostAddress dec4;
    QString err;
    CHECK(decodeShareCode(code4, dec4, &err));
    CHECK(dec4 == v4);

    QHostAddress v6("2001:db8:85a3::8a2e:370:7334");
    QString code6 = encodeShareCode(v6);
    CHECK(code6.startsWith("ICV6-"));
    QHostAddress dec6;
    CHECK(decodeShareCode(code6, dec6, &err));
    CHECK(dec6 == v6);

    // Case-insensitive + Crockford confusion chars (o->0, i/l->1)
    QString fuzzy = code6.toLower();
    fuzzy.replace('0', 'o');
    fuzzy.replace('1', 'l');
    QHostAddress decFuzzy;
    CHECK(decodeShareCode(fuzzy, decFuzzy, &err));
    CHECK(decFuzzy == v6);

    // Corrupted checksum must fail (mutate a non-padding character)
    QString bad = code6;
    int idx = bad.size() - 3;
    bad[idx] = (bad[idx] == 'A') ? 'B' : 'A';
    QHostAddress decBad;
    CHECK(!decodeShareCode(bad, decBad, &err));

    std::cout << "[PASS] testShareCodes (" << code4.toStdString() << ", " << code6.toStdString() << ")\n";
}

static void testHostInputParsing() {
    HostInput hi;
    QString err;

    CHECK(parseHostInput("[2001:db8::1]:62056", hi, &err));
    CHECK(hi.kind == AddrKind::IPv6 && hi.host == "2001:db8::1" && hi.port == 62056);

    CHECK(parseHostInput("100.64.12.34", hi, &err));
    CHECK(hi.kind == AddrKind::IPv4VLAN && hi.host == "100.64.12.34");

    CHECK(parseHostInput("civ6.example.com", hi, &err));
    CHECK(hi.kind == AddrKind::Domain && hi.host == "civ6.example.com");

    // Full Chinese invite text with share code
    QString code = encodeShareCode(QHostAddress("240e:3b7:1234::99"));
    QString invite = QString("【文明6联机邀请】\n分享码：%1\n请粘贴").arg(code);
    CHECK(parseHostInput(invite, hi, &err));
    CHECK(hi.fromShare && hi.kind == AddrKind::IPv6 && hi.host == "240e:3b7:1234::99");

    // Reject loopback & link-local
    CHECK(!parseHostInput("127.0.0.1", hi, &err));
    CHECK(!parseHostInput("fe80::1", hi, &err));
    CHECK(!parseHostInput("169.254.254.1", hi, &err));

    std::cout << "[PASS] testHostInputParsing\n";
}

static void testConfigRoundtrip() {
    QTemporaryDir tmp;
    CHECK(tmp.isValid());

    GameConfig cfg;
    cfg.role = "client";
    cfg.mode = "ipv6";
    cfg.hostAddress = "2001:db8::42";
    cfg.enableP2P = false;
    cfg.enableEnginePatch = true;
    cfg.extraFields.insert("debug_drop_direct", true);

    QString err;
    CHECK(writeGameConfig(tmp.path(), cfg, &err));
    CHECK(cfg.configSeq == 1);

    GameConfig loaded;
    CHECK(readGameConfig(tmp.path(), loaded, &err));
    CHECK(loaded.role == "client");
    CHECK(loaded.mode == "ipv6");
    CHECK(loaded.hostAddress == "2001:db8::42");
    CHECK(loaded.enableP2P == false);
    CHECK(loaded.enableEnginePatch == true);
    CHECK(loaded.configSeq == 1);
    CHECK(loaded.extraFields.value("debug_drop_direct").toBool() == true);

    // Second write auto-increments config_seq
    CHECK(writeGameConfig(tmp.path(), loaded, &err));
    CHECK(loaded.configSeq == 2);

    std::cout << "[PASS] testConfigRoundtrip\n";
}

static void writeStateFileBytes(const QString &path, const ICV6State &st) {
    QString tmpPath = path + ".tmp";
    int fd = ::open(tmpPath.toLocal8Bit().constData(), O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(fd >= 0);
    ssize_t n = ::write(fd, &st, sizeof(ICV6State));
    CHECK(n == static_cast<ssize_t>(sizeof(ICV6State)));
    ::close(fd);
    CHECK(::rename(tmpPath.toLocal8Bit().constData(), path.toLocal8Bit().constData()) == 0);
}

static void testStateFilePread() {
    QTemporaryDir tmp;
    CHECK(tmp.isValid());
    QString path = tmp.filePath(kStateFileName);

    ICV6State st{};
    st.magic = ICV6_IPC_MAGIC;
    st.abi_version = ICV6_IPC_ABI_VERSION;
    st.struct_size = sizeof(ICV6State);
    st.seq = 2; // even = stable
    st.pid = 4242;
    st.dll_state = ICV6_DLL_HOST_ACTIVE;
    st.role = ICV6_ROLE_HOST;
    st.mode = ICV6_MODE_AUTO;
    st.flags = ICV6_FLAG_HOOKS_ACTIVE | ICV6_FLAG_LOBBY_ACTIVE | ICV6_FLAG_P2P_ENABLED;
    st.local_vip[0] = 169; st.local_vip[1] = 254; st.local_vip[2] = 254; st.local_vip[3] = 1;
    st.host_vip[0]  = 169; st.host_vip[1]  = 254; st.host_vip[2]  = 254; st.host_vip[3]  = 1;
    st.patch_status = ICV6_PATCH_NETINTRO_APPLIED | ICV6_PATCH_ENET_APPLIED;
    st.dll_version = (0u << 16) | (4u << 8) | 0u;
    st.config_seq = 5;
    using namespace std::chrono;
    st.last_update_unix_ms = static_cast<uint64_t>(duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count());
    st.peer_count = 1;
    st.peers[0].vip[0] = 169; st.peers[0].vip[1] = 254; st.peers[0].vip[2] = 254; st.peers[0].vip[3] = 2;
    st.peers[0].link_type = ICV6_LINK_P2P;
    st.peers[0].state = ICV6_PEER_CONNECTED;
    st.peers[0].rtt_ms = 24;
    std::strcpy(st.peers[0].real_addr_str, "[2001:db8::2]:62056");
    st.log_head = 1;
    std::strcpy(st.log_lines[0], "12:00:00 [I] test ok");

    writeStateFileBytes(path, st);

    StateFileReader reader;
    StateSnapshot snap;
    QString err;
    CHECK(reader.read(path, snap, &err));
    CHECK(snap.alive);
    CHECK(snap.pid == 4242);
    CHECK(snap.configSeq == 5);
    CHECK(snap.role == ICV6_ROLE_HOST);
    CHECK(snap.localVip == "169.254.254.1");
    CHECK(snap.versionString() == "0.4.0");
    CHECK(snap.peers.size() == 1);
    CHECK(snap.peers[0].vip == "169.254.254.2");
    CHECK(snap.peers[0].rttMs == 24);
    CHECK(snap.logLines.size() == 1 && snap.logLines[0] == "12:00:00 [I] test ok");

    // Stateless one-shot helper should return identical snapshot
    StateSnapshot onceSnap;
    CHECK(readStateFileOnce(path, onceSnap, &err));
    CHECK(onceSnap.pid == 4242 && onceSnap.configSeq == 5);

    // Atomic inode replacement: reader must detect new inode and read new values
    st.pid = 7777;
    st.config_seq = 9;
    st.seq = 4;
    writeStateFileBytes(path, st);
    StateSnapshot snap2;
    CHECK(reader.read(path, snap2, &err));
    CHECK(snap2.pid == 7777 && snap2.configSeq == 9);

    // Odd seq (writer mid-write / retry exhaustion) must return false, NOT a zeroed snapshot
    st.seq = 5;
    writeStateFileBytes(path, st);
    StateSnapshot snapOdd;
    CHECK(!reader.read(path, snapOdd, &err));

    // Truncated / 0-byte file must return false cleanly without SIGBUS
    int tfd = ::open(path.toLocal8Bit().constData(), O_WRONLY | O_TRUNC);
    CHECK(tfd >= 0);
    ::close(tfd);
    StateSnapshot snapTrunc;
    CHECK(!reader.read(path, snapTrunc, &err));

    reader.close();
    std::cout << "[PASS] testStateFilePread\n";
}

static void testMatchCiv6Cmdline() {
    const QStringList wanted = defaultGameExes();
    QString exe, raw;

    // Direct argv[0] Windows path under Wine/Proton
    CHECK(matchCiv6Cmdline({"Z:\\mnt\\games\\Civ6\\Base\\Binaries\\Win64Steam\\CivilizationVI_DX12.exe", "-dx12"},
                           wanted, exe, raw));
    CHECK(exe == "CivilizationVI_DX12.exe");

    // Direct wine/wine64-preloader launcher
    CHECK(matchCiv6Cmdline({"/opt/proton/files/bin/wine64-preloader", "/opt/proton/files/bin/wine64",
                            "C:\\Games\\CivilizationVI.exe"},
                           wanted, exe, raw));
    CHECK(exe == "CivilizationVI.exe");

    // Outer wrappers must NOT match even when exe path appears in arguments
    CHECK(!matchCiv6Cmdline({"pressure-vessel-adverb", "--", "/opt/proton/proton", "waitforexitandrun",
                             "/home/u/Civ6/CivilizationVI_DX12.exe"},
                            wanted, exe, raw));
    CHECK(!matchCiv6Cmdline({"srt-bwrap", "--ro-bind", "/", "/", "CivilizationVI_DX12.exe"}, wanted, exe, raw));
    CHECK(!matchCiv6Cmdline({"gamemoderun", "proton", "run", "CivilizationVI_DX12.exe"}, wanted, exe, raw));
    CHECK(!matchCiv6Cmdline({"gamescope", "-f", "--", "CivilizationVI_DX12.exe"}, wanted, exe, raw));
    CHECK(!matchCiv6Cmdline({"steam-launch-wrapper", "--", "CivilizationVI.exe"}, wanted, exe, raw));

    std::cout << "[PASS] testMatchCiv6Cmdline\n";
}

static void testProcfsReads() {
    // Regression test: procfs files report st_size == 0; QTextStream::atEnd() previously read 0 lines.
    const QString selfExeName = QFileInfo(QCoreApplication::applicationFilePath()).fileName().toLower();
    QString exePath;
    bool dllLoaded = true;
    bool ws2Loaded = true;
    bool hasWine = true;
    inspectProcMaps(static_cast<uint32_t>(::getpid()), selfExeName, exePath, dllLoaded, ws2Loaded, hasWine);
    CHECK(!exePath.isEmpty());
    CHECK(QFileInfo(exePath).fileName().toLower() == selfExeName);
    CHECK(!dllLoaded && !ws2Loaded && !hasWine);

    QFile ifInet6("/proc/net/if_inet6");
    if (ifInet6.open(QIODevice::ReadOnly)) {
        const QByteArray raw = ifInet6.readAll().trimmed();
        if (!raw.isEmpty()) {
            const auto flags = readKernelIPv6Flags();
            CHECK(!flags.isEmpty());
            if (raw.contains("00000000000000000000000000000001")) {
                CHECK(flags.contains("::1"));
            }
        }
    }

    std::cout << "[PASS] testProcfsReads (self=" << exePath.toStdString() << ")\n";
}

static void testUfwParsing() {
    const QString allowed =
        "Status: active\n\n"
        "To                         Action      From\n"
        "--                         ------      ----\n"
        "62056/udp                  ALLOW IN    Anywhere\n"
        "62900:62999/udp            ALLOW IN    Anywhere\n";
    CHECK(parseUfwStatusAllowPorts(allowed));

    // DENY or REJECT must NOT be treated as allowed
    const QString denied =
        "Status: active\n"
        "62056/udp                  DENY IN     Anywhere\n"
        "62900:62999/udp            ALLOW IN    Anywhere\n";
    CHECK(!parseUfwStatusAllowPorts(denied));

    const QString rejected =
        "Status: active\n"
        "62056/udp                  ALLOW IN    Anywhere\n"
        "62900:62999/udp            REJECT IN   Anywhere\n";
    CHECK(!parseUfwStatusAllowPorts(rejected));

    // Missing lobby port range must fail
    const QString partial =
        "Status: active\n"
        "62056/udp                  ALLOW IN    Anywhere\n";
    CHECK(!parseUfwStatusAllowPorts(partial));

    std::cout << "[PASS] testUfwParsing\n";
}

static void testInjectorBusinessFailure() {
    CHECK(isInjectorBusinessFailure("Inject failed (pid 123), error 5\n"));
    CHECK(isInjectorBusinessFailure("Unload failed (pid 456)\n"));
    CHECK(isInjectorBusinessFailure("Can not find DLL \"Z:\\foo\\hookdll64.dll\"\n"));
    CHECK(isInjectorBusinessFailure("\"abc\" is not a valid PID\n"));
    CHECK(isInjectorBusinessFailure("Unknown option \"-z\"\n"));
    CHECK(!isInjectorBusinessFailure("Can not find process \"CivilizationVI_DX12.exe\"\n"));
    CHECK(!isInjectorBusinessFailure("wine: could not load kernel32.dll\n"));
    CHECK(!isInjectorBusinessFailure(""));
    std::cout << "[PASS] testInjectorBusinessFailure\n";
}

static void testWineEnvFiltering() {
    // Per-process Wine loader/bootstrap vars must NOT be copied from /proc/<pid>/environ
    CHECK(!shouldInheritWineEnvVar("WINESERVERSOCKET"));
    CHECK(!shouldInheritWineEnvVar("WINEPRELOADRESERVE"));
    CHECK(!shouldInheritWineEnvVar("WINELOADERNOEXEC"));

    // Config/sync/prefix vars MUST be preserved
    CHECK(shouldInheritWineEnvVar("WINEPREFIX"));
    CHECK(shouldInheritWineEnvVar("WINEDLLOVERRIDES"));
    CHECK(shouldInheritWineEnvVar("WINEFSYNC"));
    CHECK(shouldInheritWineEnvVar("WINEESYNC"));
    CHECK(shouldInheritWineEnvVar("WINENTSYNC"));
    CHECK(shouldInheritWineEnvVar("PROTON_NO_FSYNC"));
    CHECK(shouldInheritWineEnvVar("STEAM_COMPAT_DATA_PATH"));
    CHECK(shouldInheritWineEnvVar("STEAM_COMPAT_CLIENT_INSTALL_PATH"));
    CHECK(shouldInheritWineEnvVar("SteamAppId"));
    CHECK(shouldInheritWineEnvVar("SteamGameId"));

    // Unrelated host vars should not be matched
    CHECK(!shouldInheritWineEnvVar("PATH"));
    CHECK(!shouldInheritWineEnvVar("HOME"));

    std::cout << "[PASS] testWineEnvFiltering\n";
}

static void testNatIPv4() {
    CHECK(isNatOrPrivateIPv4(QHostAddress("100.64.0.1")));
    CHECK(isNatOrPrivateIPv4(QHostAddress("100.127.255.254")));
    CHECK(isNatOrPrivateIPv4(QHostAddress("192.168.1.10")));
    CHECK(isNatOrPrivateIPv4(QHostAddress("10.0.0.1")));
    CHECK(isNatOrPrivateIPv4(QHostAddress("172.16.5.1")));
    CHECK(isNatOrPrivateIPv4(QHostAddress("172.31.255.254")));

    CHECK(!isNatOrPrivateIPv4(QHostAddress("100.63.255.255")));
    CHECK(!isNatOrPrivateIPv4(QHostAddress("100.128.0.1")));
    CHECK(!isNatOrPrivateIPv4(QHostAddress("8.8.8.8")));
    CHECK(!isNatOrPrivateIPv4(QHostAddress("203.0.113.1")));
    std::cout << "[PASS] testNatIPv4\n";
}

static void testProbeWireProtocol() {
    uint8_t req[icv6::kProbeReqLen];
    CHECK(icv6::build_probe_req(req, 77, 123456789ULL) == icv6::kProbeReqLen);
    CHECK(icv6::is_overlay(req, sizeof(req)));
    CHECK(req[6] == icv6::MSG_PROBE_REQ);

    icv6::ProbeResp resp{};
    resp.probe_seq = 77;
    resp.echo_ts_ms = 123456789ULL;
    resp.responder_kind = icv6::RESP_GUI;
    resp.lobby_active = 1;
    resp.peer_count = 3;
    resp.host_game_port = 62056;
    resp.obs.family = 1;
    resp.obs.port = 51234;
    resp.obs.addr[0] = 198; resp.obs.addr[1] = 51; resp.obs.addr[2] = 100; resp.obs.addr[3] = 7;

    uint8_t wire[icv6::kProbeRespLen];
    CHECK(icv6::build_probe_resp(wire, icv6::HF_HOST_ORIGIN, resp) == icv6::kProbeRespLen);

    icv6::ProbeResp parsed{};
    CHECK(icv6::parse_probe_resp(wire, sizeof(wire), parsed));
    CHECK(parsed.probe_seq == 77);
    CHECK(parsed.echo_ts_ms == 123456789ULL);
    CHECK(parsed.peer_count == 3);
    CHECK(parsed.obs.port == 51234);
    std::cout << "[PASS] testProbeWireProtocol\n";
}

static void testErrorLookup() {
    ErrorInfo ei;
    CHECK(lookupErrorCode(10054, ei));
    CHECK(ei.name == "WSAECONNRESET");
    auto errs = scanLogErrors("[E] send failed error 10051\n[D] wsa 10054\n[D] wsa 10035\n");
    CHECK(errs.value(10051) == 1);
    CHECK(errs.value(10054) == 1);
    CHECK(!errs.contains(10035));
    std::cout << "[PASS] testErrorLookup\n";
}

static void testProbeLoopback() {
    HostInput in;
    in.host = "127.0.0.1";
    in.kind = AddrKind::IPv4LAN;
    in.port = kGamePort;

    ProbeResponder resp;
    QStringList okList, failList;
    QString err;
    if (!resp.start(okList, failList, &err)) {
        std::cout << "[SKIP] testProbeLoopback (" << err.toStdString() << ")\n";
        return;
    }
    ProbeReport rep = probeHost(in, 1500);
    resp.stop();
    describeProbeReport(rep);
    CHECK(rep.best == ProbeOutcome::OK);
    CHECK(rep.hasBestResp && rep.bestResp.responder_kind == icv6::RESP_GUI);
    CHECK(rep.level == 0 && !rep.title.isEmpty());

    // After stopping responder, loopback should report ICMP Port Unreachable (ConnReset)
    ProbeReport repClosed = probeHost(in, 800);
    describeProbeReport(repClosed);
    CHECK(repClosed.best == ProbeOutcome::ConnReset);
    CHECK(repClosed.level == 1 && !repClosed.title.isEmpty());
    std::cout << "[PASS] testProbeLoopback (RTT=" << rep.bestRttMs << "ms, obs=" << rep.bestObsAddr.toStdString() << ")\n";
}

static void testI18n() {
    CHECK(installAppLanguage("en") == "en");
    CHECK(activeAppLanguage() == "en");
    CHECK(trText("Host") == "Host");
    CHECK(trText("P2P Direct") == "P2P Direct");

    CHECK(installAppLanguage("zh_CN") == "zh_CN");
    CHECK(activeAppLanguage() == "zh_CN");
    CHECK(trText("Host") == QString::fromUtf8("服务器"));
    CHECK(trText("Client") == QString::fromUtf8("客户端"));
    CHECK(trText("P2P Direct") == QString::fromUtf8("P2P 直连"));
    CHECK(addrKindName(AddrKind::IPv6) == QString::fromUtf8("公网 IPv6"));

    // Reset back to English for deterministic subsequent tests
    CHECK(installAppLanguage("en") == "en");
    CHECK(trText("Host") == "Host");
    std::cout << "[PASS] testI18n\n";
}

static void testUpstreamAbiGuard() {
    CHECK(ICV6_IPC_ABI_VERSION == 2u);
    CHECK(ICV6_IPC_MAGIC == 0x36564349u); // "ICV6"
    CHECK(sizeof(ICV6State) == 10304u);
    std::cout << "[PASS] testUpstreamAbiGuard (ABI=" << ICV6_IPC_ABI_VERSION
              << ", size=" << sizeof(ICV6State) << ")\n";
}

int main(int argc, char *argv[]) {
    QCoreApplication app(argc, argv);
    testUpstreamAbiGuard();
    testI18n();
    testShareCodes();
    testHostInputParsing();
    testConfigRoundtrip();
    testStateFilePread();
    testMatchCiv6Cmdline();
    testProcfsReads();
    testUfwParsing();
    testInjectorBusinessFailure();
    testWineEnvFiltering();
    testNatIPv4();
    testProbeWireProtocol();
    testErrorLookup();
    testProbeLoopback();
    std::cout << "All Linux core unit tests passed!\n";
    return 0;
}
