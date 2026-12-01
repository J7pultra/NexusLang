export namespace main {
	
	export class LogEntry {
	    timestamp: string;
	    level: string;
	    message: string;
	
	    static createFrom(source: any = {}) {
	        return new LogEntry(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.timestamp = source["timestamp"];
	        this.level = source["level"];
	        this.message = source["message"];
	    }
	}
	export class SavedSession {
	    role: string;
	    room_name: string;
	    invite_code: string;
	    password: string;
	    nickname: string;
	    full_exit_node: boolean;
	    port: number;
	    active: boolean;
	
	    static createFrom(source: any = {}) {
	        return new SavedSession(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.role = source["role"];
	        this.room_name = source["room_name"];
	        this.invite_code = source["invite_code"];
	        this.password = source["password"];
	        this.nickname = source["nickname"];
	        this.full_exit_node = source["full_exit_node"];
	        this.port = source["port"];
	        this.active = source["active"];
	    }
	}
	export class ServiceStatus {
	    online: boolean;
	    standalone: boolean;
	    message: string;
	
	    static createFrom(source: any = {}) {
	        return new ServiceStatus(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.online = source["online"];
	        this.standalone = source["standalone"];
	        this.message = source["message"];
	    }
	}

}

export namespace telemetry {
	
	export class BandwidthStats {
	    speedIn: number;
	    speedOut: number;
	    speedInKBps: number;
	    speedOutKBps: number;
	    speedInMBps: number;
	    speedOutMBps: number;
	    totalBytesIn: number;
	    totalBytesOut: number;
	
	    static createFrom(source: any = {}) {
	        return new BandwidthStats(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.speedIn = source["speedIn"];
	        this.speedOut = source["speedOut"];
	        this.speedInKBps = source["speedInKBps"];
	        this.speedOutKBps = source["speedOutKBps"];
	        this.speedInMBps = source["speedInMBps"];
	        this.speedOutMBps = source["speedOutMBps"];
	        this.totalBytesIn = source["totalBytesIn"];
	        this.totalBytesOut = source["totalBytesOut"];
	    }
	}

}

export namespace updater {
	
	export class UpdateInfo {
	    available: boolean;
	    currentVersion: string;
	    latestVersion: string;
	    tagName: string;
	    releaseNotes: string;
	    downloadUrl: string;
	    sha256Url: string;
	    expectedSha256: string;
	    assetSize: number;
	    releaseUrl: string;
	    publishedAt: string;
	
	    static createFrom(source: any = {}) {
	        return new UpdateInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.available = source["available"];
	        this.currentVersion = source["currentVersion"];
	        this.latestVersion = source["latestVersion"];
	        this.tagName = source["tagName"];
	        this.releaseNotes = source["releaseNotes"];
	        this.downloadUrl = source["downloadUrl"];
	        this.sha256Url = source["sha256Url"];
	        this.expectedSha256 = source["expectedSha256"];
	        this.assetSize = source["assetSize"];
	        this.releaseUrl = source["releaseUrl"];
	        this.publishedAt = source["publishedAt"];
	    }
	}

}

export namespace vpn {
	
	export class HardwareInfo {
	    cpu: string;
	    cpuCores: string;
	    ram: string;
	    gpu: string;
	    os: string;
	    deviceType: string;
	    publicIp: string;
	    country: string;
	    city: string;
	
	    static createFrom(source: any = {}) {
	        return new HardwareInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.cpu = source["cpu"];
	        this.cpuCores = source["cpuCores"];
	        this.ram = source["ram"];
	        this.gpu = source["gpu"];
	        this.os = source["os"];
	        this.deviceType = source["deviceType"];
	        this.publicIp = source["publicIp"];
	        this.country = source["country"];
	        this.city = source["city"];
	    }
	}
	export class ConnectedPeer {
	    nickname: string;
	    vpnIp: string;
	    isHost: boolean;
	    pingMs: number;
	    status: string;
	    hardware: HardwareInfo;
	
	    static createFrom(source: any = {}) {
	        return new ConnectedPeer(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.nickname = source["nickname"];
	        this.vpnIp = source["vpnIp"];
	        this.isHost = source["isHost"];
	        this.pingMs = source["pingMs"];
	        this.status = source["status"];
	        this.hardware = this.convertValues(source["hardware"], HardwareInfo);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	
	export class TelemetryData {
	    state: string;
	    role: string;
	    roomName: string;
	    localIp: string;
	    pingMs: number;
	    jitterMs: number;
	    packetLossPct: number;
	    routeType: string;
	    bandwidth: telemetry.BandwidthStats;
	    fullExitNode: boolean;
	    peerCount: number;
	
	    static createFrom(source: any = {}) {
	        return new TelemetryData(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.state = source["state"];
	        this.role = source["role"];
	        this.roomName = source["roomName"];
	        this.localIp = source["localIp"];
	        this.pingMs = source["pingMs"];
	        this.jitterMs = source["jitterMs"];
	        this.packetLossPct = source["packetLossPct"];
	        this.routeType = source["routeType"];
	        this.bandwidth = this.convertValues(source["bandwidth"], telemetry.BandwidthStats);
	        this.fullExitNode = source["fullExitNode"];
	        this.peerCount = source["peerCount"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class TestResult {
	    name: string;
	    passed: boolean;
	    duration: string;
	    details: string;
	    error?: string;
	
	    static createFrom(source: any = {}) {
	        return new TestResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.passed = source["passed"];
	        this.duration = source["duration"];
	        this.details = source["details"];
	        this.error = source["error"];
	    }
	}
	export class TestSuiteSummary {
	    totalTests: number;
	    passed: number;
	    failed: number;
	    duration: string;
	    results: TestResult[];
	
	    static createFrom(source: any = {}) {
	        return new TestSuiteSummary(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.totalTests = source["totalTests"];
	        this.passed = source["passed"];
	        this.failed = source["failed"];
	        this.duration = source["duration"];
	        this.results = this.convertValues(source["results"], TestResult);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

