import AppKit
import CommonCrypto
import Security
import SwiftUI

// MARK: - 설정

/// 한 번 암호를 입력했을 때 쓸 수 있는 시간(초). 바꾸려면 10을 원하는 분으로 고치고 ./build.sh 를 다시 실행하세요.
#if TEST
let sessionLimit: TimeInterval = 4
#else
let sessionLimit: TimeInterval = 10 * 60
#endif
let warningTime: TimeInterval = min(60, sessionLimit / 2)
let maxFailures = 5
let failureDelay: TimeInterval = 30

/// 부팅 후 흐른 시간. 시계를 바꿔도 영향을 받지 않고, 잠자기 중에는 멈춘다.
func now() -> TimeInterval { ProcessInfo.processInfo.systemUptime }

// MARK: - 암호 저장 (원문 대신 솔트 + PBKDF2 해시만 저장)

struct PasswordStore {
    let file: URL

    static var standard: PasswordStore {
        let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("MacTimer")
        return PasswordStore(file: dir.appendingPathComponent("password"))
    }

    var isSet: Bool { FileManager.default.fileExists(atPath: file.path) }

    func save(_ password: String) throws {
        var salt = Data(count: 16)
        let status = salt.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }
        guard status == errSecSuccess else { throw CocoaError(.fileWriteUnknown) }
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try (salt + Self.hash(password, salt: salt)).write(to: file, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
    }

    func matches(_ password: String) -> Bool {
        guard let data = try? Data(contentsOf: file), data.count == 48 else { return false }
        return Self.hash(password, salt: Data(data.prefix(16))) == Data(data.suffix(32))
    }

    private static func hash(_ password: String, salt: Data) -> Data {
        var out = [UInt8](repeating: 0, count: 32)
        let status = CCKeyDerivationPBKDF(
            CCPBKDFAlgorithm(kCCPBKDF2), password, password.utf8.count,
            [UInt8](salt), salt.count, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), 200_000, &out, out.count)
        precondition(status == kCCSuccess)
        return Data(out)
    }
}

// MARK: - 상태

final class Model: ObservableObject {
    enum Phase { case setup, locked, running }

    @Published private(set) var phase: Phase
    @Published private(set) var used: TimeInterval = 0
    @Published private(set) var timeUp = false
    @Published var message = ""

    var onPhaseChange: (() -> Void)?
    var onWarning: (() -> Void)?
    var onTimeUp: (() -> Void)?
    var onQuit: (() -> Void)?

    private let store: PasswordStore
    private var startedAt: TimeInterval = 0
    private var warned = false
    private var failures = 0
    private var blockedUntil: TimeInterval = 0

    init(store: PasswordStore) {
        self.store = store
        phase = store.isSet ? .locked : .setup
    }

    var remaining: TimeInterval { max(0, sessionLimit - used) }

    func setPassword(_ first: String, _ second: String) {
        guard phase == .setup else { return }
        guard first.count >= 4 else { message = "암호는 4자 이상으로 정해 주세요."; return }
        guard first == second else { message = "두 암호가 서로 달라요."; return }
        do {
            try store.save(first)
            message = ""
            change(to: .locked)
        } catch {
            message = "암호를 저장하지 못했어요: \(error.localizedDescription)"
        }
    }

    func unlock(_ password: String) {
        guard phase == .locked, check(password) else { return }
        used = 0
        warned = false
        timeUp = false
        startedAt = now()
        change(to: .running)
    }

    func quit(_ password: String) {
        if phase == .setup || check(password) { onQuit?() }
    }

    func lockNow() {
        guard phase == .running else { return }
        change(to: .locked)
    }

    func tick() {
        guard phase == .running else { return }
        used = min(sessionLimit, now() - startedAt)
        if remaining <= 0 {
            timeUp = true
            change(to: .locked)
            onTimeUp?()
        } else if remaining <= warningTime, !warned {
            warned = true
            onWarning?()
        }
    }

    private func check(_ password: String) -> Bool {
        let wait = blockedUntil - now()
        guard wait <= 0 else {
            message = "\(Int(wait.rounded(.up)))초 뒤에 다시 시도해 주세요."
            return false
        }
        guard !password.isEmpty else { message = "암호를 입력해 주세요."; return false }
        if store.matches(password) {
            failures = 0
            message = ""
            return true
        }
        failures += 1
        if failures >= maxFailures {
            failures = 0
            blockedUntil = now() + failureDelay
            message = "여러 번 틀렸어요. \(Int(failureDelay))초 뒤에 다시 시도해 주세요."
        } else {
            message = "암호가 맞지 않아요."
        }
        return false
    }

    private func change(to new: Phase) {
        phase = new
        onPhaseChange?()
    }
}

// MARK: - 알람

/// 시스템 소리를 일정한 간격으로 정해진 횟수만큼 울린다.
final class Alarm {
    private(set) var playCount = 0
    private var sound: NSSound?
    private var timer: Timer?
    var isRinging: Bool { timer != nil }

    func ring(_ name: String, times: Int, every interval: TimeInterval) {
        stop()
        sound = NSSound(named: name)
        #if TEST
        sound?.volume = 0
        #endif
        playCount = 0
        play()
        let timer = Timer(timeInterval: interval, repeats: true) { [weak self] _ in
            guard let self else { return }
            if self.playCount >= times { self.stop() } else { self.play() }
        }
        RunLoop.main.add(timer, forMode: .common)
        self.timer = timer
    }

    func stop() {
        timer?.invalidate()
        timer = nil
        sound?.stop()
    }

    private func play() {
        sound?.stop()
        if sound?.play() != true { NSSound.beep() }
        playCount += 1
    }
}

// MARK: - 화면

func clock(_ seconds: Int) -> String { String(format: "%02d:%02d", seconds / 60, seconds % 60) }

struct LockView: View {
    @ObservedObject var model: Model
    let showsForm: Bool
    @State private var password = ""
    @State private var confirm = ""
    @FocusState private var focused: Bool

    private var isSetup: Bool { model.phase == .setup }
    private var title: String {
        isSetup ? "부모님 암호 만들기" : model.timeUp ? "시간이 다 됐어요" : "맥이 잠겨 있어요"
    }
    private var subtitle: String {
        isSetup ? "이 암호를 아는 사람만 사용 시간을 줄 수 있어요."
            : "암호를 입력하면 \(Int(sessionLimit / 60))분 동안 쓸 수 있어요."
    }

    var body: some View {
        ZStack {
            Color(red: 0.08, green: 0.11, blue: 0.16).ignoresSafeArea()
            if showsForm { form }
        }
        .environment(\.colorScheme, .dark)
    }

    private var form: some View {
        VStack(spacing: 14) {
            Image(systemName: model.timeUp ? "hourglass.bottomhalf.filled" : "lock.fill")
                .font(.system(size: 44)).foregroundStyle(.orange)
            Text(title).font(.system(size: 30, weight: .bold))
            Text(subtitle).foregroundStyle(.secondary).padding(.bottom, 10)
            SecureField("암호", text: $password)
                .focused($focused).onSubmit(submit)
            if isSetup {
                SecureField("암호 다시 입력", text: $confirm).onSubmit(submit)
            }
            Text(model.message.isEmpty ? " " : model.message).foregroundStyle(.orange)
            Button(action: submit) {
                Text(isSetup ? "암호 저장" : "시작하기").frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent).tint(.orange)
            Button(isSetup ? "종료" : "암호 입력 후 앱 종료") {
                model.quit(password)
                clear()
            }
            .buttonStyle(.plain).foregroundStyle(.secondary).padding(.top, 8)
        }
        .textFieldStyle(.roundedBorder)
        .controlSize(.large)
        .font(.system(size: 15))
        .foregroundStyle(.white)
        .frame(width: 320)
        .onAppear { DispatchQueue.main.async { focused = true } }
    }

    private func submit() {
        if isSetup { model.setPassword(password, confirm) } else { model.unlock(password) }
        clear()
    }

    private func clear() {
        password = ""
        confirm = ""
        focused = true
    }
}

struct TimerView: View {
    @ObservedObject var model: Model
    let size: CGSize

    var body: some View {
        // 두 숫자의 합이 항상 제한 시간과 같도록 한쪽에서 다른 쪽을 계산한다.
        let used = Int(model.used)
        let left = Int(sessionLimit) - used
        let urgent = model.remaining <= warningTime
        // 화면 크기가 달라도 비율이 유지되도록 창 크기를 기준으로 글자 크기를 정한다.
        let unit = min(size.width, size.height * 1.6)
        VStack(spacing: unit * 0.04) {
            HStack(spacing: unit * 0.04) {
                item("사용 시간", clock(used), .primary, unit)
                item("남은 시간", clock(left), urgent ? .red : .primary, unit)
            }
            ProgressView(value: model.used, total: sessionLimit)
                .tint(urgent ? .red : .orange).controlSize(.large)
            HStack {
                Text(urgent ? "곧 잠겨요. 저장하세요!" : " ")
                    .font(.system(size: unit * 0.04, weight: .semibold)).foregroundStyle(.red)
                Spacer()
                Button("지금 잠그기") { model.lockNow() }.controlSize(.large)
            }
        }
        .padding(unit * 0.05)
        .frame(width: size.width, height: size.height)
        .background(Color(nsColor: .windowBackgroundColor), in: RoundedRectangle(cornerRadius: 20))
    }

    private func item(_ label: String, _ value: String, _ color: Color, _ unit: CGFloat) -> some View {
        VStack(spacing: unit * 0.01) {
            Text(label).font(.system(size: unit * 0.045)).foregroundStyle(.secondary)
            Text(value).font(.system(size: unit * 0.155, weight: .semibold)).monospacedDigit()
                .lineLimit(1).minimumScaleFactor(0.5).foregroundStyle(color)
        }
        .frame(maxWidth: .infinity)
    }
}

// MARK: - 창

/// 테두리 없는 창도 키보드 입력을 받을 수 있게 한다.
final class LockWindow: NSWindow {
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { true }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    let model: Model
    private(set) var lockWindows: [NSWindow] = []
    private(set) var timerPanel: NSPanel?
    let alarm = Alarm()
    private var ticker: Timer?
    private var quitApproved = false
    private var isUpdatingWindows = false
    var setPresentation: (NSApplication.PresentationOptions) -> Void = { options in
        #if !TEST
        NSApp.presentationOptions = options
        #endif
    }

    init(model: Model) { self.model = model }

    func applicationDidFinishLaunching(_ notification: Notification) {
        model.onPhaseChange = { [weak self] in
            self?.alarm.stop()
            self?.updateWindows()
        }
        // 1분 전: 3번. 종료: 약 15초 동안, 암호를 맞게 입력하면 바로 멈춘다.
        model.onWarning = { [weak self] in self?.alarm.ring("Glass", times: 3, every: 1) }
        model.onTimeUp = { [weak self] in self?.alarm.ring("Ping", times: 20, every: 0.75) }
        model.onQuit = { [weak self] in
            self?.quitApproved = true
            NSApp.terminate(nil)
        }
        NotificationCenter.default.addObserver(
            forName: NSApplication.didChangeScreenParametersNotification, object: nil, queue: .main
        ) { [weak self] _ in self?.updateWindows() }

        let ticker = Timer(timeInterval: 0.25, repeats: true) { [weak self] _ in self?.tick() }
        RunLoop.main.add(ticker, forMode: .common)
        self.ticker = ticker
        updateWindows()
    }

    /// 암호 없이 종료할 수 없다. 단, 로그아웃·재시동·시스템 종료는 막지 않는다.
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        let reason = NSAppleEventManager.shared().currentAppleEvent?
            .attributeDescriptor(forKeyword: AEKeyword(kAEQuitReason))
        return quitApproved || reason != nil ? .terminateNow : .terminateCancel
    }

    private func tick() {
        model.tick()
        #if !TEST
        if model.phase != .running, !NSApp.isActive { focusLock() }
        #endif
    }

    private func updateWindows() {
        // 화면 모드를 바꾸면 그 도중에 화면 변경 알림이 와서 이 함수가 다시 불린다.
        // 겹쳐 실행되어 창이 남지 않도록 막고, 창은 모드를 바꾼 다음에 만든다.
        guard !isUpdatingWindows else { return }
        isUpdatingWindows = true
        defer { isUpdatingWindows = false }
        setPresentation(model.phase == .running ? [] : [
            .hideDock, .hideMenuBar, .disableProcessSwitching, .disableForceQuit,
            .disableHideApplication, .disableAppleMenu,
        ])
        lockWindows.forEach { $0.orderOut(nil) }
        lockWindows = []
        timerPanel?.orderOut(nil)
        timerPanel = nil
        if model.phase == .running { showTimer() } else { showLock() }
    }

    private func showLock() {
        #if TEST
        let frames = [NSRect(x: 0, y: 0, width: 900, height: 600)]
        #else
        let frames = NSScreen.screens.map(\.frame)
        #endif
        // screens[0]은 메뉴 막대가 있는 주 화면. 입력창은 여기에만 둔다.
        for (index, frame) in frames.enumerated() {
            let window = LockWindow(contentRect: frame, styleMask: .borderless, backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            window.contentView = NSHostingView(rootView: LockView(model: model, showsForm: index == 0))
            window.setFrame(frame, display: true)
            #if !TEST
            window.level = .screenSaver
            window.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .stationary, .ignoresCycle]
            #else
            window.alphaValue = 0  // 테스트에서는 보이지 않게 띄운다.
            #endif
            window.orderFrontRegardless()
            lockWindows.append(window)
        }
        #if !TEST
        focusLock()
        #endif
    }

    private func focusLock() {
        NSApp.activate(ignoringOtherApps: true)
        lockWindows.first?.makeKeyAndOrderFront(nil)
    }

    private func showTimer() {
        let panel = NSPanel(contentRect: .zero, styleMask: [.borderless, .nonactivatingPanel],
                            backing: .buffered, defer: false)
        // 가로와 세로를 각각 절반으로 해서 전체 화면 넓이의 1/4을 차지한다.
        let screen = NSScreen.screens.first?.frame.size ?? NSSize(width: 1440, height: 900)
        let size = NSSize(width: screen.width / 2, height: screen.height / 2)
        panel.contentView = NSHostingView(rootView: TimerView(model: model, size: size))
        panel.setContentSize(size)
        panel.isReleasedWhenClosed = false
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.hidesOnDeactivate = false
        panel.isMovableByWindowBackground = true
        panel.level = .statusBar
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .stationary]
        if let area = NSScreen.screens.first?.visibleFrame {
            panel.setFrameOrigin(NSPoint(x: area.maxX - panel.frame.width - 16, y: area.maxY - panel.frame.height - 16))
        }
        #if TEST
        panel.alphaValue = 0
        #endif
        panel.orderFrontRegardless()
        timerPanel = panel
    }
}

// MARK: - 시작

// 빌드 확인용: 화면을 잠그지 않고 앱이 실행되는지만 알려 준다.
if CommandLine.arguments.contains("--check") {
    print("OK")
    exit(0)
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
#if TEST
let testDir = URL(fileURLWithPath: CommandLine.arguments[1])
let delegate = AppDelegate(model: Model(store: PasswordStore(file: testDir.appendingPathComponent("password"))))
startTests(delegate, output: testDir)
#else
let delegate = AppDelegate(model: Model(store: .standard))
#endif
app.delegate = delegate
app.run()
