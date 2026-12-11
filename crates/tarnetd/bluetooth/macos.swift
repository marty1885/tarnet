import CoreBluetooth
import Darwin
import Foundation

private let service = CBUUID(string: "AD089F45-536C-4EB5-8915-60460E9A96D0")
private let linuxPSM: CBL2CAPPSM = 0x0081
private let namePrefix = "TN-"
private let readySignal = Data([1])
// Use short, paced writes with minimum-MPS LE controllers.
private let radioWriteSize = 19
private let radioWriteInterval = DispatchTimeInterval.milliseconds(2)

private func report(_ message: String) {
    FileHandle.standardError.write(Data("Core Bluetooth: \(message)\n".utf8))
}

private func fail(_ message: String) -> Never {
    report(message)
    exit(1)
}

// Bridges a single L2CAP channel to a local byte stream. All state and radio
// stream operations stay on the main run loop. Each worker holds one chunk.
private final class ChannelBridge: NSObject, StreamDelegate {
    private let channel: CBL2CAPChannel
    private let source: FileHandle
    private let sink: FileHandle
    private let closed: () -> Void
    private var outgoing = Data()
    private var offset = 0
    private var pacingWrite = false
    private var readingRadio = false
    private var openedInput = false
    private var openedOutput = false
    private var ready = false
    private var finished = false

    init(channel: CBL2CAPChannel, source: FileHandle, sink: FileHandle,
         closed: @escaping () -> Void) {
        self.channel = channel
        self.source = source
        self.sink = sink
        self.closed = closed
    }

    func open() {
        for stream in [channel.inputStream as Stream, channel.outputStream as Stream] {
            stream.delegate = self
            stream.schedule(in: .main, forMode: .default)
            stream.open()
        }
    }

    private func finish(_ error: Error? = nil) {
        guard !finished else { return }
        finished = true
        if let error = error { report(error.localizedDescription) }
        for stream in [channel.inputStream as Stream, channel.outputStream as Stream] {
            stream.delegate = nil
            stream.remove(from: .main, forMode: .default)
            stream.close()
        }
        if source === sink {
            // Unblock a worker already waiting on the Unix socket.
            Darwin.shutdown(source.fileDescriptor, SHUT_RDWR)
        }
        closed()
    }

    func stream(_ stream: Stream, handle event: Stream.Event) {
        guard !finished else { return }
        switch event {
        case .openCompleted:
            if stream === channel.inputStream { openedInput = true }
            if stream === channel.outputStream { openedOutput = true }
            if openedInput && openedOutput && !ready {
                do {
                    try sink.write(contentsOf: readySignal)
                } catch {
                    finish(error)
                    return
                }
                ready = true
                readLocal()
                readRadio()
            }
        case .hasSpaceAvailable:
            writeRadio()
        case .hasBytesAvailable:
            readRadio()
        case .errorOccurred, .endEncountered:
            finish(stream.streamError)
        default:
            break
        }
    }

    private func readLocal() {
        DispatchQueue.global(qos: .utility).async {
            // Keep only one slow-link frame outside the bounded local socket.
            var buffer = [UInt8](repeating: 0, count: 260)
            var count: Int
            repeat {
                count = Darwin.read(self.source.fileDescriptor, &buffer, buffer.count)
            } while count < 0 && errno == EINTR
            guard count > 0 else {
                DispatchQueue.main.async { self.finish() }
                return
            }
            let data = Data(buffer.prefix(count))
            DispatchQueue.main.async {
                guard !self.finished else { return }
                self.outgoing = data
                self.offset = 0
                self.writeRadio()
            }
        }
    }

    private func writeRadio() {
        guard ready, !finished, !pacingWrite, !outgoing.isEmpty,
              let output = channel.outputStream, output.hasSpaceAvailable else { return }
        let count = outgoing.withUnsafeBytes { bytes in
            output.write(bytes.bindMemory(to: UInt8.self).baseAddress! + offset,
                         maxLength: min(bytes.count - offset, radioWriteSize))
        }
        if count < 0 {
            finish(output.streamError)
            return
        }
        if count == 0 { return }
        offset += count
        pacingWrite = true
        DispatchQueue.main.asyncAfter(deadline: .now() + radioWriteInterval) {
            self.pacingWrite = false
            guard !self.finished else { return }
            if self.offset == self.outgoing.count {
                self.outgoing = Data()
                self.readLocal()
            } else {
                self.writeRadio()
            }
        }
    }

    private func readRadio() {
        guard ready, !finished, !readingRadio,
              let input = channel.inputStream, input.hasBytesAvailable else { return }
        var buffer = [UInt8](repeating: 0, count: 4096)
        let count = input.read(&buffer, maxLength: buffer.count)
        guard count > 0 else {
            finish(input.streamError)
            return
        }

        readingRadio = true
        let data = Data(buffer.prefix(count))
        DispatchQueue.global(qos: .utility).async {
            do {
                try self.sink.write(contentsOf: data)
            } catch {
                DispatchQueue.main.async { self.finish(error) }
                return
            }
            DispatchQueue.main.async {
                self.readingRadio = false
                self.readRadio()
            }
        }
    }
}

private final class Dialer: NSObject, CBCentralManagerDelegate, CBPeripheralDelegate {
    private let target: UUID?
    private let explicitPSM: CBL2CAPPSM?
    private var central: CBCentralManager!
    private var peripheral: CBPeripheral?
    private var psm = linuxPSM
    private var bridge: ChannelBridge?

    init(target: UUID?, explicitPSM: CBL2CAPPSM?) {
        self.target = target
        self.explicitPSM = explicitPSM
        super.init()
        central = CBCentralManager(delegate: self, queue: nil)
    }

    func centralManagerDidUpdateState(_ central: CBCentralManager) {
        switch central.state {
        case .poweredOn:
            central.scanForPeripherals(withServices: [service])
        case .unknown, .resetting:
            break
        default:
            fail("adapter unavailable (state \(central.state.rawValue))")
        }
    }

    func centralManager(
        _ central: CBCentralManager, didDiscover candidate: CBPeripheral,
        advertisementData: [String: Any], rssi RSSI: NSNumber
    ) {
        guard peripheral == nil,
              target == nil || target == candidate.identifier else { return }
        let name = advertisementData[CBAdvertisementDataLocalNameKey] as? String ?? ""
        let advertisedPSM = name.hasPrefix(namePrefix)
            ? CBL2CAPPSM(name.dropFirst(namePrefix.count), radix: 16)
            : nil
        psm = explicitPSM ?? advertisedPSM ?? linuxPSM
        report("discovered \(candidate.identifier), PSM \(String(psm, radix: 16))")
        peripheral = candidate
        candidate.delegate = self
        central.stopScan()
        central.connect(candidate)
    }

    func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        report("connected to \(peripheral.identifier), opening L2CAP")
        peripheral.openL2CAPChannel(psm)
    }

    func centralManager(
        _ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral, error: Error?
    ) {
        fail(error?.localizedDescription ?? "connection failed")
    }

    func centralManager(
        _ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?
    ) {
        fail(error?.localizedDescription ?? "peripheral disconnected")
    }

    func peripheral(_ peripheral: CBPeripheral, didOpen channel: CBL2CAPChannel?, error: Error?) {
        guard let channel = channel else { fail(error?.localizedDescription ?? "L2CAP open failed") }
        report("opened L2CAP PSM \(String(channel.psm, radix: 16))")
        let bridge = ChannelBridge(channel: channel, source: .standardInput, sink: .standardOutput) {
            exit(0)
        }
        self.bridge = bridge
        bridge.open()
    }
}

private func connectLocal(_ path: String) throws -> FileHandle {
    var address = sockaddr_un()
    let pathBytes = Array(path.utf8CString)
    guard pathBytes.count <= MemoryLayout.size(ofValue: address.sun_path) else {
        throw POSIXError(.ENAMETOOLONG)
    }
    address.sun_family = sa_family_t(AF_UNIX)
    withUnsafeMutableBytes(of: &address.sun_path) { destination in
        pathBytes.withUnsafeBytes { destination.copyBytes(from: $0) }
    }
    let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { throw POSIXError(.init(rawValue: errno) ?? .EIO) }
    let size = socklen_t(MemoryLayout<sockaddr_un>.size)
    let connected = withUnsafePointer(to: &address) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            Darwin.connect(fd, $0, size)
        }
    }
    if connected != 0 {
        let error = POSIXError(.init(rawValue: errno) ?? .EIO)
        Darwin.close(fd)
        throw error
    }
    return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
}

private final class Listener: NSObject, CBPeripheralManagerDelegate {
    private let path: String
    private var manager: CBPeripheralManager!
    private var channels: [ObjectIdentifier: ChannelBridge] = [:]
    private var advertised = false

    init(path: String) {
        self.path = path
        super.init()
        report("starting peripheral manager (authorization state \(CBManager.authorization.rawValue))")
        manager = CBPeripheralManager(delegate: self, queue: nil)
        DispatchQueue.global(qos: .utility).async {
            // Tarnet holds this pipe open for the lifetime of the listener.
            _ = try? FileHandle.standardInput.read(upToCount: 1)
            exit(0)
        }
    }

    func peripheralManagerDidUpdateState(_ peripheral: CBPeripheralManager) {
        report("peripheral manager state \(peripheral.state.rawValue)")
        switch peripheral.state {
        case .poweredOn:
            peripheral.publishL2CAPChannel(withEncryption: false)
        case .unknown, .resetting:
            break
        default:
            fail("adapter unavailable (state \(peripheral.state.rawValue))")
        }
    }

    func peripheralManager(
        _ peripheral: CBPeripheralManager, didPublishL2CAPChannel psm: CBL2CAPPSM, error: Error?
    ) {
        if let error = error { fail(error.localizedDescription) }
        let hex = String(psm, radix: 16)
        report("listening on L2CAP PSM 0x\(hex)")
        peripheral.startAdvertising([
            CBAdvertisementDataServiceUUIDsKey: [service],
            CBAdvertisementDataLocalNameKey: namePrefix + hex,
        ])
    }

    func peripheralManagerDidStartAdvertising(_ peripheral: CBPeripheralManager, error: Error?) {
        if let error = error { fail(error.localizedDescription) }
        if !advertised {
            advertised = true
            FileHandle.standardOutput.write(readySignal)
        }
    }

    func peripheralManager(
        _ peripheral: CBPeripheralManager, didOpen channel: CBL2CAPChannel?, error: Error?
    ) {
        guard let channel = channel else {
            if let error = error { report(error.localizedDescription) }
            return
        }

        let socket: FileHandle
        do {
            socket = try connectLocal(path)
        } catch {
            report(error.localizedDescription)
            channel.inputStream.close()
            channel.outputStream.close()
            return
        }

        let id = ObjectIdentifier(channel)
        let bridge = ChannelBridge(channel: channel, source: socket, sink: socket) { [weak self] in
            self?.channels.removeValue(forKey: id)
        }
        channels[id] = bridge
        bridge.open()
    }
}

// Invoked in a private tarnetd child process so Core Bluetooth owns its main run loop.
@_cdecl("tarnet_bluetooth_main")
public func tarnetBluetoothMain(_ mode: UnsafePointer<CChar>, _ value: UnsafePointer<CChar>) {
    signal(SIGPIPE, SIG_IGN)
    switch String(cString: mode) {
    case "listen":
        let listener = Listener(path: String(cString: value))
        withExtendedLifetime(listener) { RunLoop.main.run() }
    case "connect":
        let parts = String(cString: value).split(separator: "/", omittingEmptySubsequences: false)
        guard let peer = parts.first, parts.count <= 2 else { fail("expected auto or a peripheral UUID, with optional /0xPSM") }
        let target = UUID(uuidString: String(peer))
        guard peer == "auto" || target != nil else { fail("expected auto or a peripheral UUID") }
        var psm: CBL2CAPPSM?
        if parts.count == 2 {
            guard parts[1].hasPrefix("0x"),
                  let parsed = CBL2CAPPSM(parts[1].dropFirst(2), radix: 16),
                  (0x80...0xff).contains(parsed) else { fail("expected a dynamic LE PSM in hexadecimal") }
            psm = parsed
        }
        let dialer = Dialer(target: target, explicitPSM: psm)
        withExtendedLifetime(dialer) { RunLoop.main.run() }
    default:
        fail("expected listen PATH or connect PEER")
    }
}
