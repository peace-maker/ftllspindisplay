from dataclasses import dataclass
import ipaddress
import queue
import random
import time

from PIL import Image
from pwn import *

BROADCAST_PORT = 50100
LISTEN_PORT = 50105

class ProtocolCommand:
    DMZ_F20AD_ANGLECONTROL = 24
    DMZ_F20AD_BINSEND = 56
    DMZ_F20AD_BLEVOLUME = 35
    DMZ_F20AD_BRIGHTNESS = 19
    DMZ_F20AD_CHANGEFILE = 52
    DMZ_F20AD_CLOCKSET = 33
    DMZ_F20AD_COMMANDCONNECT = 16
    DMZ_F20AD_DELETEFILE = 50
    DMZ_F20AD_DEVICENAMESETTING = 22
    DMZ_F20AD_DEVICESWITCH = 23
    DMZ_F20AD_DISPLAYMODE = 36
    DMZ_F20AD_FILEHEADERSEND = 54
    DMZ_F20AD_FILESEND = 48
    DMZ_F20AD_FIRMWAREPACKAGESEND = 21
    DMZ_F20AD_GESTURE_CONTROL = 37
    DMZ_F20AD_GETBINPARAM = 57
    DMZ_F20AD_GETFIRMWAREVERSION = 17
    DMZ_F20AD_GROUP = 81
    DMZ_F20AD_HEARTBEAT = 20
    DMZ_F20AD_JOINTMODEL = 82
    DMZ_F20AD_LANCHANGE = 7
    DMZ_F20AD_MATCHINGCODE = 34
    DMZ_F20AD_MOVEFILE = 51
    DMZ_F20AD_NOTICEAUDIO = 58
    DMZ_F20AD_OTHERCONTROL = 6
    DMZ_F20AD_PARAMETERQUERY = 18
    DMZ_F20AD_PLAYCONTROL = 53
    DMZ_F20AD_PLAYLISTQUERY = 49
    DMZ_F20AD_PROHEADER = -6
    DMZ_F20AD_PROJECTION = 55
    DMZ_F20AD_PROTOCOLHEADER = 104
    DMZ_F20AD_RESET = 25
    DMZ_F20AD_SELECTDEVICE = 83
    DMZ_F20AD_SWITCHPARAMETER = 32
    DMZ_F20AD_SYNC = 80
    DMZ_F20AD_TRANSCODING = 59
    DMZ_F20AD_UDP_BROADCASTSEND = 0
    DMZ_F20AD_UDP_CONNECT = 1
    DMZ_F20AD_UDP_PASSWORDCHANGE = 5
    DMZ_F20AD_UDP_PASSWORDCHECK = 2
    DMZ_F20AD_WORKMODEL = 26
    PROTOCOL_VERSION = 3

def crc16(data: bytes) -> int:
    crc16H = (0, -63, -127, 64, 1, -64, -128, 65, 1, -64, -128, 65, 0, -63, -127, 64, 1, -64, -128, 65, 0, -63, -127, 64, 0, -63, -127, 64, 1, -64, -128, 65, 1, -64, -128, 65, 0, -63, -127, 64, 0, -63, -127, 64, 1, -64, -128, 65, 0, -63, -127, 64, 1, -64, -128, 65, 1, -64, -128, 65, 0, -63, -127, 64, 1, -64, -128, 65, 0, -63, -127, 64, 0, -63, -127, 64, 1, -64, -128, 65, 0, -63, -127, 64, 1, -64, -128, 65, 1, -64, -128, 65, 0, -63, -127, 64, 0, -63, -127, 64, 1, -64, -128, 65, 1, -64, -128, 65, 0, -63, -127, 64, 1, -64, -128, 65, 0, -63, -127, 64, 0, -63, -127, 64, 1, -64, -128, 65, 1, -64, -128, 65, 0, -63, -127, 64, 0, -63, -127, 64, 1, -64, -128, 65, 0, -63, -127, 64, 1, -64, -128, 65, 1, -64, -128, 65, 0, -63, -127, 64, 0, -63, -127, 64, 1, -64, -128, 65, 1, -64, -128, 65, 0, -63, -127, 64, 1, -64, -128, 65, 0, -63, -127, 64, 0, -63, -127, 64, 1, -64, -128, 65, 0, -63, -127, 64, 1, -64, -128, 65, 1, -64, -128, 65, 0, -63, -127, 64, 1, -64, -128, 65, 0, -63, -127, 64, 0, -63, -127, 64, 1, -64, -128, 65, 1, -64, -128, 65, 0, -63, -127, 64, 0, -63, -127, 64, 1, -64, -128, 65, 0, -63, -127, 64, 1, -64, -128, 65, 1, -64, -128, 65, 0, -63, -127, 64)
    crc16L = (0, -64, -63, 1, -61, 3, 2, -62, -58, 6, 7, -57, 5, -59, -60, 4, -52, 12, 13, -51, 15, -49, -50, 14, 10, -54, -53, 11, -55, 9, 8, -56, -40, 24, 25, -39, 27, -37, -38, ProtocolCommand.DMZ_F20AD_WORKMODEL, 30, -34, -33, 31, -35, 29, 28, -36, 20, -44, -43, 21, -41, 23, 22, -42, -46, 18, 19, -45, 17, -47, -48, 16, -16, 48, 49, -15, 51, -13, -14, 50, ProtocolCommand.DMZ_F20AD_FILEHEADERSEND, -10, -9, ProtocolCommand.DMZ_F20AD_PROJECTION, -11, 53, 52, -12, 60, -4, -3, 61, -1, 63, 62, -2, -6, ProtocolCommand.DMZ_F20AD_NOTICEAUDIO, ProtocolCommand.DMZ_F20AD_TRANSCODING, -5, ProtocolCommand.DMZ_F20AD_GETBINPARAM, -7, -8, ProtocolCommand.DMZ_F20AD_BINSEND, 40, -24, -23, 41, -21, 43, 42, -22, -18, 46, 47, -17, 45, -19, -20, 44, -28, ProtocolCommand.DMZ_F20AD_DISPLAYMODE, ProtocolCommand.DMZ_F20AD_GESTURE_CONTROL, -27, 39, -25, -26, 38, ProtocolCommand.DMZ_F20AD_MATCHINGCODE, -30, -29, ProtocolCommand.DMZ_F20AD_BLEVOLUME, -31, ProtocolCommand.DMZ_F20AD_CLOCKSET, ProtocolCommand.DMZ_F20AD_SWITCHPARAMETER, -32, -96, 96, 97, -95, 99, -93, -94, 98, 102, -90, -89, 103, -91, 101, 100, -92, 108, -84, -83, 109, -81, 111, 110, -82, -86, 106, 107, -85, 105, -87, -88, ProtocolCommand.DMZ_F20AD_PROTOCOLHEADER, 120, -72, -71, 121, -69, 123, 122, -70, -66, 126, 127, -65, 125, -67, -68, 124, -76, 116, 117, -75, 119, -73, -74, 118, 114, -78, -77, 115, -79, 113, 112, -80, ProtocolCommand.DMZ_F20AD_SYNC, -112, -111, ProtocolCommand.DMZ_F20AD_GROUP, -109, ProtocolCommand.DMZ_F20AD_SELECTDEVICE, ProtocolCommand.DMZ_F20AD_JOINTMODEL, -110, -106, 86, 87, -105, 85, -107, -108, 84, -100, 92, 93, -99, 95, -97, -98, 94, 90, -102, -101, 91, -103, 89, 88, -104, -120, 72, 73, -119, 75, -117, -118, 74, 78, -114, -113, 79, -115, 77, 76, -116, 68, -124, -123, 69, -121, 71, 70, -122, -126, 66, 67, -125, 65, -127, -128, 64)
    b = 255
    i = 255
    for d in data:
        i2 = (i ^ d) & 255
        i3 = b ^ crc16H[i2]
        b2 = crc16L[i2]
        i = i3
        b = b2
    return (((b & 255) << 8) | (i & 255)) & 65535

class bytetube(tube):
    def __init__(self, data: bytes, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.data = data
        self.idx = 0

    def recv_raw(self, numb: int) -> bytes:
        ret = self.data[self.idx:self.idx+numb]
        if not ret:
            raise EOFError()
        self.idx += numb
        return ret
@dataclass
class DeviceParameter:
    sd_capacity_total: int
    sd_capacity_available: int
    sn: bytes
    device_name: bytes
    device_model: bytes
    device_switch: bool
    factory_year: int
    factory_month: int
    factory_day: int
    max_fps: int
    content_type: int
    device_diam: int
    jpg_size: int
    jpg_width: int
    flags: int
    wifi_name: bytes
    wifi_password: bytes
    lan_name: bytes
    lan_password: bytes
    udpcheck_password: bytes
    lan_connected: int
    wifi_showed: int
    udpcheck_switched: int
    other_control: int
    time_shutdown: int
    time_boot: int
    shutdown_hour: int
    shutdown_minutes: int
    boot_hour: int
    boot_minutes: int
    work_auto: int
    gesture_control: int
    ble_switch: bool
    volume: int
    angle: int
    brightness: int
    display_mode: int
    led_g: int
    led_b: int
    coordinate_x: int
    coordinate_y: int
    sync_flag: int
    group_num: int
    joint_model: int

@dataclass
class BinConfigure:
    led_num: int
    subsection: int
    lamps: int
    rows: int
    color: int
    bit: int
    orientation: int
    per_bar: int
    adjust: bytes
    light: list[float]

class F20AD:
    def __init__(self):
        self.sendQueue = queue.Queue()
        self.cmdChannel = None
        self.dataChannel = None
        self.projectionData = []
        self.projectionIdx = 0
        self.displayIP = None
        self.content_type = 0

        self.displayFound = threading.Event()
        self.udpListen = server(LISTEN_PORT, bindaddr="10.10.10.3", fam="ipv4", typ="udp", callback=self.udpCallback, blocking=True)
        self.stopBroadcast = False
        self.broadcastRandom = random.randint(0, 2**32)
        self.broadcastThread = Thread(target=self.udpBroadcast)
        self.broadcastThread.daemon = True
        self.broadcastThread.start()

        self.lastHeartbeat = 0

    def udpCallback(self, r: remote):
        print(f"UDP Connection")
        while True:
            data = r.recv()
            print(f"< {data.hex()}")
            if data[0] != ProtocolCommand.DMZ_F20AD_PROTOCOLHEADER:
                continue
            if data[1] != ProtocolCommand.DMZ_F20AD_UDP_CONNECT:
                continue

            connectStatus = data[4]
            isPassword = data[5]
            name = data[6:31].rstrip(b'\x00')
            mac = data[31:37]
            type = data[37]
            version = data[38]
            ip = ipaddress.ip_address(data[39:43])
            print(f"Connect Status: {connectStatus}")
            print(f"Is Password: {isPassword}")
            print(f"Name: {name}")
            print(f"MAC: {mac.hex()}")
            print(f"Type: {type}")
            print(f"Version: {version}")
            print(f"IP: {ip}")

            self.displayIP = r.rhost
            try:
                self.commandChannel = remote(r.rhost, 50110, timeout=20)
                self.commandChannel.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 3072)
            except:
                print("Failed to connect to command channel")
                return
            self.stopBroadcast = True
            self.displayFound.set()
            break

    def udpBroadcast(self):
        while not self.stopBroadcast:
            # interfaces = socket.getaddrinfo(host=socket.gethostname(), port=None, family=socket.AF_INET)
            # allips = [ip[-1][0] for ip in interfaces]
            # for ip in allips:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.bind(("10.10.10.3", 0))
            payload = (
                p8(ProtocolCommand.DMZ_F20AD_PROTOCOLHEADER) +
                p8(0) + 
                p16(4) + 
                p32(self.broadcastRandom)
            )
            payload += p16(crc16(payload))
            sock.sendto(payload, ("255.255.255.255", BROADCAST_PORT))
            sleep(1)
            sock.close()
            sleep(1)

    def commandLoop(self):
        while True:
            if time.time() - self.lastHeartbeat > 10:
                self.sendCommand(ProtocolCommand.DMZ_F20AD_HEARTBEAT)
            if not self.sendQueue.empty():
                self.commandChannel.send(self.sendQueue.get())
            data = self.commandChannel.recv(timeout=1.0)
            if not data or data[0] != ProtocolCommand.DMZ_F20AD_PROTOCOLHEADER:
                continue
            cmd = data[1]
            cmd_data = bytetube(data[4:])
            match cmd:
                case ProtocolCommand.DMZ_F20AD_COMMANDCONNECT:
                    pass
                case ProtocolCommand.DMZ_F20AD_HEARTBEAT:
                    print("Heartbeat")
                    self.lastHeartbeat = time.time()
                case ProtocolCommand.DMZ_F20AD_GETFIRMWAREVERSION:
                    version = cmd_data.u8() * 100 + cmd_data.u8()
                    device_type = cmd_data.u8()
                    protocol_version = cmd_data.u8()
                    print(f"Firmware Version: {version}, Device Type: {device_type}, Protocol Version: {protocol_version}")
                case ProtocolCommand.DMZ_F20AD_PARAMETERQUERY:
                    sd_capacity_total = cmd_data.u32()
                    sd_capacity_available = cmd_data.u32()
                    # print(f"SD Card Capacity - Total: {sd_capacity_total}, Available: {sd_capacity_available}")
                    serial_number = cmd_data.recvn(6)
                    # print(f"Serial Number: {serial_number.hex()}")
                    device_name = cmd_data.recvn(25).rstrip(b'\x00')
                    device_model = cmd_data.recvn(25).rstrip(b'\x00')
                    device_switch = cmd_data.u8()
                    # print(f"Device Name: {device_name}, Device Model: {device_model}, Device Switch: {device_switch}")
                    factory_year = cmd_data.u8()
                    factory_month = cmd_data.u8()
                    factory_day = cmd_data.u8()
                    # print(f"Factory Date: {factory_year}-{factory_month}-{factory_day}")
                    max_fps = cmd_data.u8()
                    content_type = cmd_data.u8()
                    device_diam = cmd_data.u16()
                    jpg_size = cmd_data.u16()
                    jpg_width = cmd_data.u16()
                    # print(f"Max FPS: {max_fps}, Content Type: {content_type}, Device Diameter: {device_diam}, JPG Size: {jpg_size}, JPG Width: {jpg_width}")
                    flags = cmd_data.u16()
                    cmd_data.recvn(10)
                    wifi_name = cmd_data.recvn(25).rstrip(b'\x00')
                    wifi_password = cmd_data.recvn(25).rstrip(b'\x00')
                    lan_name = cmd_data.recvn(33).rstrip(b'\x00')
                    lan_password = cmd_data.recvn(65).rstrip(b'\x00')
                    udpcheck_password = cmd_data.recvn(9).rstrip(b'\x00')
                    # print(f"WiFi Name: {wifi_name}, WiFi Password: {wifi_password}")
                    # print(f"LAN Name: {lan_name}, LAN Password: {lan_password}")
                    # print(f"UDP Check Password: {udpcheck_password}")
                    lan_connected = cmd_data.u8()
                    wifi_showed = cmd_data.u8()
                    udpcheck_switched = cmd_data.u8()
                    other_control = cmd_data.u8()
                    cmd_data.recvn(15)
                    time_shutdown = cmd_data.u8()
                    time_boot = cmd_data.u8()
                    shutdown_hour = cmd_data.u8()
                    shutdown_minutes = cmd_data.u8()
                    boot_hour = cmd_data.u8()
                    boot_minutes = cmd_data.u8()
                    work_auto = cmd_data.u8()
                    gesture_control = cmd_data.u8()
                    blevol = cmd_data.u8()
                    ble_switch = 1 & (blevol >> 7)
                    volume = blevol & 31
                    cmd_data.recvn(15)
                    angle = cmd_data.u16()
                    brightness = cmd_data.u8()
                    display_mode = cmd_data.u8()
                    led_g = cmd_data.u8()
                    led_b = cmd_data.u8()
                    cmd_data.recvn(18)
                    coordinate_x = cmd_data.u16()
                    coordinate_y = cmd_data.u16()
                    sync_flag = cmd_data.u8()
                    group_num = cmd_data.u8()
                    joint_model = cmd_data.u8()
                    self.deviceParameter = DeviceParameter(sd_capacity_total, sd_capacity_available, serial_number, device_name, device_model, device_switch, factory_year, factory_month, factory_day, max_fps, content_type, device_diam, jpg_size, jpg_width, flags, wifi_name, wifi_password, lan_name, lan_password, udpcheck_password, lan_connected, wifi_showed, udpcheck_switched, other_control, time_shutdown, time_boot, shutdown_hour, shutdown_minutes, boot_hour, boot_minutes, work_auto, gesture_control, ble_switch, volume, angle, brightness, display_mode, led_g, led_b, coordinate_x, coordinate_y, sync_flag, group_num, joint_model)
                    print(self.deviceParameter)
                case ProtocolCommand.DMZ_F20AD_TRANSCODING:
                    led_num = cmd_data.u16()
                    rows = cmd_data.u16()
                    direction = cmd_data.u8()
                    delivery_times = cmd_data.u8()
                    light_bar_num = cmd_data.u8()
                    quality = cmd_data.u8()
                    adjust_data = cmd_data.recvn(256)
                    ratio_data = cmd_data.recvn(led_num)
                    print(f"Transcoding - LED Num: {led_num}, Rows: {rows}, Direction: {direction}, Delivery Times: {delivery_times}, Light Bar Num: {light_bar_num}, Quality: {quality}")
                    print(f"Adjust Data: {adjust_data}")
                    print(f"Ratio Data: {ratio_data}")
                case ProtocolCommand.DMZ_F20AD_PLAYLISTQUERY:
                    fileListBytes = data[6:-2]
                    if data[5] == 0:
                        self.fileListBytes = fileListBytes
                    else:
                        self.fileListBytes += fileListBytes
                    print(f"Receive filelist chunk {data[4]}/{data[5]+1}")
                    if data[4] == data[5] + 1:
                        numFiles = len(self.fileListBytes) // 180
                        file_raw = bytetube(self.fileListBytes)
                        for i in range(numFiles):
                            name = file_raw.recvn(101).rstrip(b'\x00')
                            type = file_raw.u8()
                            unkw = file_raw.u16()
                            file_time = file_raw.u16()
                            repeating = file_raw.u8()
                            show = file_raw.u8()
                            file_id = file_raw.recvn(9)
                            status = file_raw.u8()
                            file_times = file_raw.recvn(40)
                            file_raw.recvn(22)
                            print(f"{i:02}. {name} {type=} {unkw=} {file_time=} {repeating=} {show=} {file_id=} {status=} {file_times=}")
                case ProtocolCommand.DMZ_F20AD_PLAYCONTROL:
                    isorderplay = cmd_data.u8()
                    sort = cmd_data.u8()
                    print(f"PlayControl {isorderplay=} {sort=}")
                    if self.deviceParameter.content_type == 1:
                        pass # request binparameter
                case ProtocolCommand.DMZ_F20AD_PROJECTION:
                    projection_state = cmd_data.u8()
                    print(f"Projection {projection_state=}")
                    if self.projectionData and projection_state == 0:
                        self.projectionThread = Thread(target=self.handleProjection)
                        self.projectionThread.daemon = True
                        self.projectionThread.start()
                case _:
                    print(f"Unknown command {cmd} {data.hex()}")


    def sendCommand(self, command: int, payload: bytes = b""):
        payload = (
            p8(ProtocolCommand.DMZ_F20AD_PROTOCOLHEADER) +
            p8(command) + 
            p16(len(payload)) + 
            payload
        )
        payload += p16(crc16(payload))
        self.sendQueue.put(payload)

    def startProjection(self):
        if self.dataChannel is None:
            try:
                self.dataChannel = remote(self.displayIP, 50115, timeout=20)
                self.dataChannel.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 100 * 1024)
            except Exception as e:
                print(f"Error connecting to data channel: {e}")
                return
        self.sendCommand(ProtocolCommand.DMZ_F20AD_PROJECTION, b'\x01')

    def queueProjectionData(self, data: bytes):
        self.projectionData.append(data)

    def handleProjection(self):
        while self.projectionIdx < len(self.projectionData):
            self.sendProjectionData(self.projectionData[self.projectionIdx])
            self.projectionIdx += 1
            self.projectionIdx %= len(self.projectionData)
            sleep(0.01)

    def sendProjectionData(self, data: bytes):
        if self.dataChannel is None:
            print("Data channel not connected")
            return
        length = p32(len(data))
        payload = p8(0xfa) + length[:3] + data
        for part in group(1024, payload):
            self.dataChannel.send(part)

client = F20AD()
client.displayFound.wait()
client.sendCommand(ProtocolCommand.DMZ_F20AD_COMMANDCONNECT, b"\x02")
client.sendCommand(ProtocolCommand.DMZ_F20AD_GETFIRMWAREVERSION)
client.sendCommand(ProtocolCommand.DMZ_F20AD_PARAMETERQUERY)
client.sendCommand(ProtocolCommand.DMZ_F20AD_PLAYLISTQUERY)

jpg = BytesIO()
im = Image.open("wat.png").convert("RGB").save(jpg, "JPEG", quality=50)
client.queueProjectionData(jpg.getvalue())
jpg = BytesIO()
im = Image.open("wat2.png").convert("RGB").save(jpg, "JPEG", quality=50)
client.queueProjectionData(jpg.getvalue())
jpg = BytesIO()
im = Image.open("wat3.png").convert("RGB").save(jpg, "JPEG", quality=50)
client.queueProjectionData(jpg.getvalue())
client.startProjection()

client.commandLoop()
# client.sendCommand(ProtocolCommand.DMZ_F20AD_TRANSCODING)

client.commandChannel.interactive()