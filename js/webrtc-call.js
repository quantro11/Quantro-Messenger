/**
 * Quantro WebRTC Encrypted Audio, HD Video & 1080p Screen-Share Manager (v25.0)
 * - Uses DTLS-SRTP transport encryption + Zero-Trust BFF signaling (/api/realtime).
 * - True HD 1080p/720p adaptive camera capture + 2.5 Mbps camera / 4.5 Mbps screen-share bitrate tuning.
 * - Zero mirroring by default (mirrorLocalVideo = false) + optional OEM pixel un-flip compensation.
 * - Real-time on-device Canvas2D background & studio effects via hot-swapped sender.replaceTrack().
 * - Ultra-sharp 1080p screen sharing with contentHint = 'detail' & degradationPreference = 'maintain-resolution'.
 */

import { VideoEffectsPipeline, normalizeVideoEffectId } from './video-effects.js';

export const CALL_STATES = {
  IDLE: 'idle',
  CALLING: 'calling',
  RINGING: 'ringing',
  CONNECTED: 'connected',
  ENDED: 'ended',
};

const DEFAULT_ICE_SERVERS = [
  {
    urls: [
      'stun:stun.l.google.com:19302',
      'stun:stun1.l.google.com:19302',
      'stun:stun2.l.google.com:19302',
      'stun:stun3.l.google.com:19302',
      'stun:stun.cloudflare.com:3478',
    ],
  },
];

const DISCONNECT_GRACE_MS = 16_000;
const ICE_RESTART_DELAY_MS = 2_500;
const MAX_ICE_RESTART_ATTEMPTS = 2;

export const CALL_QUALITY_PROFILES = Object.freeze({
  camera_hd: { maxBitrate: 3_500_000, minBitrateKbps: 1200, startBitrateKbps: 2400, maxBitrateKbps: 4500, maxFramerate: 30, contentHint: 'motion', degradationPreference: 'maintain-framerate' },
  camera_low: { maxBitrate: 750_000, minBitrateKbps: 300, startBitrateKbps: 550, maxBitrateKbps: 900, maxFramerate: 24, contentHint: 'motion', degradationPreference: 'balanced' },
  screen_hd: { maxBitrate: 5_500_000, minBitrateKbps: 2000, startBitrateKbps: 3800, maxBitrateKbps: 6000, maxFramerate: 30, contentHint: 'detail', degradationPreference: 'maintain-resolution' },
});

/**
 * Boosts WebRTC SDP video bandwidth & initial bitrate so Chromium/Android WebView
 * starts immediately at sharp HD (~2.4 Mbps camera / 3.8 Mbps screen) instead of 300 kbps.
 */
export function boostVideoSdpQuality(sdpText, profileKey = 'camera_hd') {
  if (typeof sdpText !== 'string' || !sdpText.includes('m=video')) return sdpText;
  const prof = CALL_QUALITY_PROFILES[profileKey] || CALL_QUALITY_PROFILES.camera_hd;
  const maxAsKbps = prof.maxBitrateKbps || Math.round(prof.maxBitrate / 1000);
  const maxTiasBps = maxAsKbps * 1000;
  const googParams = `x-google-min-bitrate=${prof.minBitrateKbps};x-google-start-bitrate=${prof.startBitrateKbps};x-google-max-bitrate=${maxAsKbps}`;

  const lines = sdpText.split(/\r?\n/);
  const out = [];
  let inVideo = false;
  let videoPayloadTypes = new Set();
  let bandwidthInjected = false;

  for (let i = 0; i < lines.length; i++) {
    let line = lines[i];
    if (line.startsWith('m=video ')) {
      inVideo = true;
      bandwidthInjected = false;
      const parts = line.trim().split(/\s+/);
      videoPayloadTypes = new Set(parts.slice(3));
      out.push(line);
      continue;
    }
    if (line.startsWith('m=') && !line.startsWith('m=video ')) {
      inVideo = false;
    }
    if (inVideo) {
      if (line.startsWith('b=AS:') || line.startsWith('b=TIAS:')) continue;
      if (line.startsWith('c=IN ') && !bandwidthInjected) {
        out.push(line);
        out.push(`b=AS:${maxAsKbps}`);
        out.push(`b=TIAS:${maxTiasBps}`);
        bandwidthInjected = true;
        continue;
      }
      if (line.startsWith('a=fmtp:')) {
        const m = line.match(/^a=fmtp:(\d+)\s+(.*)$/);
        if (m && videoPayloadTypes.has(m[1]) && !line.includes('x-google-start-bitrate') && !line.includes('apt=')) {
          line = `${line};${googParams}`;
        }
      }
    }
    out.push(line);
  }
  return out.join('\r\n');
}

export function createSignalPayload(type, { callId, roomId = null, fromId, fromName, mode = 'audio', sdp = null, candidate = null, renegotiate = false }) {
  return {
    type, // 'offer' | 'answer' | 'ice' | 'hangup' | 'reject'
    callId,
    roomId,
    fromId,
    fromName,
    mode,
    sdp,
    candidate,
    ...(renegotiate ? { renegotiate: true } : {}),
    sentAt: new Date().toISOString(),
  };
}

export class WebRtcCallManager {
  constructor({ sendSignal, onStateChange, onStreamsChange, onStatsUpdate, rtcFactory = null } = {}) {
    this.sendSignal = sendSignal || (() => {});
    this.onStateChange = onStateChange || (() => {});
    this.onStreamsChange = onStreamsChange || (() => {});
    this.onStatsUpdate = onStatsUpdate || (() => {});
    this.rtcFactory = rtcFactory || ((cfg) => new RTCPeerConnection(cfg));

    this.iceServers = DEFAULT_ICE_SERVERS;
    this.hasTurn = false;
    this.protectIp = false;
    this.lowData = false;

    this.state = CALL_STATES.IDLE;
    this.callId = null;
    this.roomId = null;
    this.mode = 'audio';
    this.peerName = '';
    this.pc = null;
    this.localStream = null;
    this.rawCameraTrack = null;
    this.screenTrack = null;
    this.remoteStream = null;
    this.pendingOffer = null;
    this.pendingCandidates = [];
    this.remoteDescSet = false;
    this.micMuted = false;
    this.camOff = false;
    this.facingMode = 'user';
    this.mirrorLocalVideo = false;
    this.hardwareUnflip = false;
    this.videoEffect = 'none';
    this.screenSharing = false;
    this.effectsPipeline = new VideoEffectsPipeline();
    this.startedAt = null;
    this.isInitiator = false;
    this.reconnecting = false;
    this._myId = null;
    this._myName = '';
    this._disconnectTimer = null;
    this._iceRestartTimer = null;
    this._statsInterval = null;
    this._retuneTimers = [];
    this._iceRestartAttempts = 0;
  }

  setIceConfig({ iceServers = DEFAULT_ICE_SERVERS, hasTurn = false, protectIp = false, lowData = false } = {}) {
    if (Array.isArray(iceServers) && iceServers.length) this.iceServers = iceServers;
    this.hasTurn = Boolean(hasTurn);
    this.protectIp = Boolean(protectIp);
    this.lowData = Boolean(lowData);
  }

  _setState(next, meta = {}) {
    this.state = next;
    this.onStateChange(next, {
      callId: this.callId,
      roomId: this.roomId,
      mode: this.mode,
      peerName: this.peerName,
      micMuted: this.micMuted,
      camOff: this.camOff,
      facingMode: this.facingMode,
      screenSharing: this.screenSharing,
      videoEffect: this.videoEffect,
      hardwareUnflip: this.hardwareUnflip,
      reconnecting: this.reconnecting,
      startedAt: this.startedAt,
      ...meta,
    });
  }

  _clearReconnectTimers() {
    if (this._disconnectTimer) { clearTimeout(this._disconnectTimer); this._disconnectTimer = null; }
    if (this._iceRestartTimer) { clearTimeout(this._iceRestartTimer); this._iceRestartTimer = null; }
  }

  _clearTuningAndStatsTimers() {
    if (this._statsInterval) { clearInterval(this._statsInterval); this._statsInterval = null; }
    while (this._retuneTimers.length) {
      clearTimeout(this._retuneTimers.pop());
    }
  }

  _scheduleQualityRetunes(profileKey) {
    this._tuneVideoSenderQuality(profileKey);
    [1000, 3200].forEach((delay) => {
      const t = setTimeout(() => {
        if (this.pc && this.state === CALL_STATES.CONNECTED) {
          this._tuneVideoSenderQuality(this.screenSharing ? 'screen_hd' : (this.lowData ? 'camera_low' : 'camera_hd'));
        }
      }, delay);
      this._retuneTimers.push(t);
    });
  }

  _startStatsMonitor() {
    if (this._statsInterval || !this.pc || typeof this.pc.getStats !== 'function') return;
    this._statsInterval = setInterval(async () => {
      if (!this.pc || this.state !== CALL_STATES.CONNECTED) return;
      try {
        const report = await this.pc.getStats();
        let bestW = 0;
        let bestH = 0;
        let bestFps = 0;
        let codecName = '';
        const codecs = new Map();
        report.forEach((s) => {
          if (s.type === 'codec' && s.mimeType?.startsWith('video/')) {
            codecs.set(s.id, s.mimeType.replace('video/', ''));
          }
        });
        report.forEach((s) => {
          if ((s.type === 'inbound-rtp' || s.type === 'outbound-rtp') && s.kind === 'video') {
            const w = Number(s.frameWidth || 0);
            const h = Number(s.frameHeight || 0);
            const fps = Math.round(Number(s.framesPerSecond || 0));
            if (w * h >= bestW * bestH) {
              bestW = w;
              bestH = h;
              bestFps = fps || bestFps;
              if (s.codecId && codecs.has(s.codecId)) codecName = codecs.get(s.codecId);
            }
          }
        });
        if (bestH > 0) {
          this.onStatsUpdate({ width: bestW, height: bestH, fps: bestFps, codec: codecName, screenSharing: this.screenSharing });
        }
      } catch { /* ignore stats errors */ }
    }, 2500);
  }

  async _attemptIceRestart() {
    if (!this.pc || !this.callId || this.state === CALL_STATES.IDLE) return;
    if (this._iceRestartAttempts >= MAX_ICE_RESTART_ATTEMPTS) return;
    this._iceRestartAttempts += 1;
    try {
      if (typeof this.pc.restartIce === 'function') this.pc.restartIce();
      if (this.isInitiator && typeof this.pc.createOffer === 'function') {
        const offer = await this.pc.createOffer({ iceRestart: true });
        await this.pc.setLocalDescription(offer);
        this.sendSignal(createSignalPayload('offer', {
          callId: this.callId,
          roomId: this.roomId,
          fromId: this._myId,
          fromName: this._myName,
          mode: this.mode,
          sdp: offer,
          renegotiate: true,
        }));
      }
    } catch { /* wait for grace timer or peer renegotiation */ }
  }

  _handleTransientDisconnect(isFailed = false) {
    if (!this.pc || this.state === CALL_STATES.IDLE) return;
    this.reconnecting = true;
    this._setState(this.state, { reconnecting: true });

    if (isFailed && this._iceRestartAttempts < MAX_ICE_RESTART_ATTEMPTS) {
      this._attemptIceRestart().catch(() => {});
    } else if (!this._iceRestartTimer && this._iceRestartAttempts < MAX_ICE_RESTART_ATTEMPTS) {
      this._iceRestartTimer = setTimeout(() => {
        this._iceRestartTimer = null;
        const cs = this.pc?.connectionState;
        const ics = this.pc?.iceConnectionState;
        if (cs === 'disconnected' || cs === 'failed' || ics === 'disconnected' || ics === 'failed') {
          this._attemptIceRestart().catch(() => {});
        }
      }, ICE_RESTART_DELAY_MS);
    }

    if (!this._disconnectTimer) {
      this._disconnectTimer = setTimeout(() => {
        this._disconnectTimer = null;
        const cs = this.pc?.connectionState;
        const ics = this.pc?.iceConnectionState;
        const recovered = cs === 'connected' || ics === 'connected' || ics === 'completed';
        if (!recovered && this.state !== CALL_STATES.IDLE) {
          this.hangup(this._myId, this._myName, false, 'connection_lost');
        }
      }, DISCONNECT_GRACE_MS);
    }
  }

  _buildCameraConstraints(facing) {
    if (this.lowData) {
      return {
        facingMode: { ideal: facing },
        width: { ideal: 640 },
        height: { ideal: 360 },
        frameRate: { ideal: 24, max: 24 },
      };
    }
    const isMobileUa = typeof navigator !== 'undefined' && /Android|iPhone|iPad|Mobile/i.test(navigator.userAgent || '');
    if (isMobileUa) {
      // Native hardware 720p@30fps stream on mobile HAL avoids slow 15fps photo-mode sensors
      return {
        facingMode: { ideal: facing },
        width: { ideal: 1280, min: 640 },
        height: { ideal: 720, min: 480 },
        frameRate: { ideal: 30, min: 24 },
      };
    }
    return {
      facingMode: { ideal: facing },
      width: { ideal: 1920, min: 960 },
      height: { ideal: 1080, min: 540 },
      frameRate: { ideal: 30, min: 24 },
    };
  }

  async _acquireMedia(mode) {
    if (typeof navigator === 'undefined' || !navigator.mediaDevices?.getUserMedia) {
      return null;
    }
    const audioConstraints = {
      echoCancellation: true,
      noiseSuppression: true,
      autoGainControl: true,
      sampleRate: 48000,
    };
    const facing = this.facingMode || 'user';
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        audio: audioConstraints,
        video: mode === 'video' ? this._buildCameraConstraints(facing) : false,
      });
      const vTrack = stream.getVideoTracks()[0] || null;
      if (vTrack) {
        this.rawCameraTrack = vTrack;
        if ('contentHint' in vTrack) {
          try { vTrack.contentHint = 'motion'; } catch { /* noop */ }
        }
      }
      return stream;
    } catch {
      if (mode === 'video') {
        // Fallback to 720p, then audio-only
        try {
          const hdStream = await navigator.mediaDevices.getUserMedia({
            audio: audioConstraints,
            video: { facingMode: facing, width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 30 } },
          });
          this.rawCameraTrack = hdStream.getVideoTracks()[0] || null;
          return hdStream;
        } catch {
          try { return await navigator.mediaDevices.getUserMedia({ audio: true, video: false }); } catch { return null; }
        }
      }
      return null;
    }
  }

  async _tuneVideoSenderQuality(profileKey = 'camera_hd') {
    if (!this.pc || typeof this.pc.getSenders !== 'function') return;
    const sender = this.pc.getSenders().find((s) => s.track && s.track.kind === 'video');
    if (!sender) return;
    const prof = CALL_QUALITY_PROFILES[profileKey] || CALL_QUALITY_PROFILES.camera_hd;
    if (sender.track && 'contentHint' in sender.track) {
      try { sender.track.contentHint = prof.contentHint; } catch { /* noop */ }
    }
    if (typeof sender.getParameters !== 'function' || typeof sender.setParameters !== 'function') return;
    try {
      const params = sender.getParameters() || {};
      if (!Array.isArray(params.encodings) || !params.encodings.length) {
        params.encodings = [{}];
      }
      params.encodings[0].maxBitrate = prof.maxBitrate;
      params.encodings[0].maxFramerate = prof.maxFramerate;
      params.encodings[0].scaleResolutionDownBy = 1;
      params.encodings[0].priority = 'high';
      params.encodings[0].networkPriority = 'high';
      params.degradationPreference = prof.degradationPreference;
      await sender.setParameters(params);
    } catch { /* browser may restrict some encoding fields */ }
  }

  _preferHighEfficiencyVideoCodecs() {
    if (!this.pc || typeof this.pc.getTransceivers !== 'function') return;
    if (typeof RTCRtpReceiver === 'undefined' || typeof RTCRtpReceiver.getCapabilities !== 'function') return;
    try {
      const caps = RTCRtpReceiver.getCapabilities('video');
      if (!caps?.codecs?.length) return;
      // Hardware-accelerated H.264 FIRST guarantees silky 30fps HD on 99% of Android/iOS phones
      // without CPU software AV1/VP9 throttling; VP8/VP9/AV1 remain as clean fallbacks.
      const priority = ['video/H264', 'video/VP8', 'video/VP9', 'video/AV1'];
      const sorted = [...caps.codecs].sort((a, b) => {
        const ia = priority.indexOf(a.mimeType);
        const ib = priority.indexOf(b.mimeType);
        const pa = ia === -1 ? 99 : ia;
        const pb = ib === -1 ? 99 : ib;
        if (pa !== pb) return pa - pb;
        // Prefer H.264 High / Constrained Baseline hardware profiles
        const fa = String(a.sdpFmtpLine || '');
        const fb = String(b.sdpFmtpLine || '');
        const ha = /profile-level-id=(640c|42e0)/i.test(fa) ? 0 : 1;
        const hb = /profile-level-id=(640c|42e0)/i.test(fb) ? 0 : 1;
        return ha - hb;
      });
      for (const tr of this.pc.getTransceivers()) {
        if (tr.sender?.track?.kind === 'video' && typeof tr.setCodecPreferences === 'function') {
          tr.setCodecPreferences(sorted);
        }
      }
    } catch { /* ignore unsupported codec preference APIs */ }
  }

  _initPeerConnection(myId, myName) {
    this._myId = myId;
    this._myName = myName;
    const cfg = {
      iceServers: this.iceServers,
      iceCandidatePoolSize: 4,
      bundlePolicy: 'max-bundle',
      rtcpMuxPolicy: 'require',
    };
    if (this.protectIp && this.hasTurn) {
      cfg.iceTransportPolicy = 'relay';
    }
    this.pc = this.rtcFactory(cfg);
    this.remoteDescSet = false;
    this.reconnecting = false;
    this._iceRestartAttempts = 0;
    this._clearReconnectTimers();
    this.remoteStream = typeof MediaStream !== 'undefined' ? new MediaStream() : null;

    this.pc.onicecandidate = (ev) => {
      if (ev.candidate) {
        this.sendSignal(createSignalPayload('ice', {
          callId: this.callId,
          roomId: this.roomId,
          fromId: myId,
          fromName: myName,
          mode: this.mode,
          candidate: ev.candidate.toJSON ? ev.candidate.toJSON() : ev.candidate,
        }));
      }
    };

    this.pc.ontrack = (ev) => {
      if (ev.receiver && 'playoutDelayHint' in ev.receiver) {
        try { ev.receiver.playoutDelayHint = 0.05; } catch { /* noop */ }
      }
      if (this.remoteStream && ev.streams && ev.streams[0]) {
        ev.streams[0].getTracks().forEach((tr) => {
          if (!this.remoteStream.getTracks().some((x) => x.id === tr.id)) {
            this.remoteStream.addTrack(tr);
          }
        });
        this.onStreamsChange({ localStream: this.localStream, remoteStream: this.remoteStream, screenSharing: this.screenSharing });
      }
    };

    const onTransportHealthy = () => {
      this._clearReconnectTimers();
      this._iceRestartAttempts = 0;
      const wasReconnecting = this.reconnecting;
      this.reconnecting = false;
      if (!this.startedAt) this.startedAt = Date.now();
      this._scheduleQualityRetunes(this.screenSharing ? 'screen_hd' : (this.lowData ? 'camera_low' : 'camera_hd'));
      this._startStatsMonitor();
      if (this.state !== CALL_STATES.CONNECTED || wasReconnecting) {
        this._setState(CALL_STATES.CONNECTED, { reconnecting: false });
      }
    };

    this.pc.onconnectionstatechange = () => {
      const s = this.pc?.connectionState;
      if (s === 'connected') {
        onTransportHealthy();
      } else if (s === 'disconnected') {
        // Transient network hiccup / Wi-Fi↔4G switch: NEVER drop immediately!
        this._handleTransientDisconnect(false);
      } else if (s === 'failed') {
        // Attempt automatic ICE restart before ever dropping the call
        this._handleTransientDisconnect(true);
      } else if (s === 'closed' && this.state !== CALL_STATES.IDLE) {
        this.hangup(myId, myName, false, 'closed');
      }
    };

    this.pc.oniceconnectionstatechange = () => {
      const ics = this.pc?.iceConnectionState;
      if (ics === 'connected' || ics === 'completed') {
        onTransportHealthy();
      } else if (ics === 'disconnected') {
        this._handleTransientDisconnect(false);
      } else if (ics === 'failed') {
        this._handleTransientDisconnect(true);
      }
    };

    if (this.localStream) {
      this.localStream.getTracks().forEach((track) => this.pc.addTrack(track, this.localStream));
      this._preferHighEfficiencyVideoCodecs();
      this._tuneVideoSenderQuality(this.lowData ? 'camera_low' : 'camera_hd');
    }
  }

  async _flushPendingCandidates() {
    if (!this.pc || !this.remoteDescSet) return;
    const queued = this.pendingCandidates.splice(0);
    for (const c of queued) {
      try { await this.pc.addIceCandidate(c); } catch { /* ignore stale ICE */ }
    }
  }

  async _replaceOutgoingVideoTrack(nextTrack, profileKey = 'camera_hd') {
    if (!nextTrack) return;
    nextTrack.enabled = !this.camOff;
    if (this.localStream) {
      this.localStream.getVideoTracks().forEach((tr) => {
        if (tr !== nextTrack) this.localStream.removeTrack(tr);
      });
      if (!this.localStream.getVideoTracks().includes(nextTrack)) {
        this.localStream.addTrack(nextTrack);
      }
    } else if (typeof MediaStream !== 'undefined') {
      this.localStream = new MediaStream([nextTrack]);
    }
    if (this.pc && typeof this.pc.getSenders === 'function') {
      const sender = this.pc.getSenders().find((s) => s.track && s.track.kind === 'video');
      if (sender && typeof sender.replaceTrack === 'function') {
        await sender.replaceTrack(nextTrack);
      }
      await this._tuneVideoSenderQuality(profileKey);
    }
    this.onStreamsChange({ localStream: this.localStream, remoteStream: this.remoteStream, screenSharing: this.screenSharing });
  }

  async startCall({ myId, myName, peerName, roomId = null, mode = 'audio', demoMode = false }) {
    if (this.state !== CALL_STATES.IDLE) return;
    this.callId = `call-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    this.roomId = roomId;
    this.mode = mode;
    this.peerName = peerName || 'Karşı Taraf';
    this.micMuted = false;
    this.camOff = mode !== 'video';
    this.screenSharing = false;
    this.videoEffect = 'none';
    this.hardwareUnflip = false;
    this.isInitiator = true;
    this.reconnecting = false;
    this.pendingCandidates = [];

    this.localStream = await this._acquireMedia(mode);
    this.onStreamsChange({ localStream: this.localStream, remoteStream: null, screenSharing: false });

    if (demoMode) {
      this._setState(CALL_STATES.CALLING, { demo: true });
      setTimeout(() => {
        if (this.state === CALL_STATES.CALLING) {
          this.startedAt = Date.now();
          this._setState(CALL_STATES.CONNECTED, { demo: true });
        }
      }, 900);
      return;
    }

    this._initPeerConnection(myId, myName);
    this._setState(CALL_STATES.CALLING);

    const rawOffer = await this.pc.createOffer();
    const offer = rawOffer?.sdp
      ? { type: rawOffer.type, sdp: boostVideoSdpQuality(rawOffer.sdp, this.lowData ? 'camera_low' : 'camera_hd') }
      : rawOffer;
    await this.pc.setLocalDescription(offer);
    this.sendSignal(createSignalPayload('offer', {
      callId: this.callId,
      roomId: this.roomId,
      fromId: myId,
      fromName: myName,
      mode: this.mode,
      sdp: offer,
    }));
  }

  async handleSignal(signal, { myId, myName }) {
    if (!signal || String(signal.fromId) === String(myId)) return;

    if (signal.type === 'offer') {
      // Seamless ICE-restart renegotiation on an active call without dropping media
      if (signal.renegotiate && signal.callId === this.callId && this.pc) {
        try {
          await this.pc.setRemoteDescription(signal.sdp);
          this.remoteDescSet = true;
          await this._flushPendingCandidates();
          const answer = await this.pc.createAnswer();
          await this.pc.setLocalDescription(answer);
          this.sendSignal(createSignalPayload('answer', {
            callId: this.callId,
            roomId: this.roomId,
            fromId: myId,
            fromName: myName,
            mode: this.mode,
            sdp: answer,
            renegotiate: true,
          }));
        } catch { /* ignore transient glare */ }
        return;
      }
      if (this.state !== CALL_STATES.IDLE) return;
      this.callId = signal.callId;
      this.roomId = signal.roomId || this.roomId;
      this.mode = signal.mode || 'audio';
      this.peerName = signal.fromName || 'Gelen Arama';
      this.isInitiator = false;
      this.pendingOffer = signal.sdp;
      this.pendingCandidates = [];
      this._setState(CALL_STATES.RINGING, { incoming: true });
      return;
    }

    if (signal.type === 'answer' && this.pc && signal.callId === this.callId) {
      const boostedAnswer = signal.sdp?.sdp
        ? { type: signal.sdp.type, sdp: boostVideoSdpQuality(signal.sdp.sdp, this.screenSharing ? 'screen_hd' : (this.lowData ? 'camera_low' : 'camera_hd')) }
        : signal.sdp;
      await this.pc.setRemoteDescription(boostedAnswer);
      this.remoteDescSet = true;
      await this._flushPendingCandidates();
      if (!this.startedAt) this.startedAt = Date.now();
      this._scheduleQualityRetunes(this.screenSharing ? 'screen_hd' : (this.lowData ? 'camera_low' : 'camera_hd'));
      this._startStatsMonitor();
      this._setState(CALL_STATES.CONNECTED, { reconnecting: false });
      return;
    }

    if (signal.type === 'ice' && signal.callId === this.callId && signal.candidate) {
      if (this.pc && this.remoteDescSet) {
        try { await this.pc.addIceCandidate(signal.candidate); } catch { /* ignore late ICE */ }
      } else {
        this.pendingCandidates.push(signal.candidate);
      }
      return;
    }

    if ((signal.type === 'hangup' || signal.type === 'reject') && signal.callId === this.callId) {
      this._cleanup();
      this._setState(CALL_STATES.IDLE, { reason: signal.type });
    }
  }

  async acceptIncoming({ myId, myName }) {
    if (this.state !== CALL_STATES.RINGING || !this.pendingOffer) return;
    this.localStream = await this._acquireMedia(this.mode);
    this.onStreamsChange({ localStream: this.localStream, remoteStream: null, screenSharing: false });

    this._initPeerConnection(myId, myName);
    const boostedOffer = this.pendingOffer?.sdp
      ? { type: this.pendingOffer.type, sdp: boostVideoSdpQuality(this.pendingOffer.sdp, this.lowData ? 'camera_low' : 'camera_hd') }
      : this.pendingOffer;
    await this.pc.setRemoteDescription(boostedOffer);
    this.remoteDescSet = true;
    await this._flushPendingCandidates();

    const rawAnswer = await this.pc.createAnswer();
    const answer = rawAnswer?.sdp
      ? { type: rawAnswer.type, sdp: boostVideoSdpQuality(rawAnswer.sdp, this.lowData ? 'camera_low' : 'camera_hd') }
      : rawAnswer;
    await this.pc.setLocalDescription(answer);
    this.pendingOffer = null;

    this.sendSignal(createSignalPayload('answer', {
      callId: this.callId,
      roomId: this.roomId,
      fromId: myId,
      fromName: myName,
      mode: this.mode,
      sdp: answer,
    }));
    this.startedAt = Date.now();
    this._scheduleQualityRetunes(this.lowData ? 'camera_low' : 'camera_hd');
    this._startStatsMonitor();
    this._setState(CALL_STATES.CONNECTED);
  }

  toggleMute() {
    this.micMuted = !this.micMuted;
    if (this.localStream) {
      this.localStream.getAudioTracks().forEach((tr) => { tr.enabled = !this.micMuted; });
    }
    this._setState(this.state);
    return this.micMuted;
  }

  toggleCamera() {
    this.camOff = !this.camOff;
    if (this.localStream) {
      this.localStream.getVideoTracks().forEach((tr) => { tr.enabled = !this.camOff; });
    }
    if (this.rawCameraTrack) this.rawCameraTrack.enabled = !this.camOff;
    this._setState(this.state);
    return this.camOff;
  }

  async _rebuildCameraEffectTrack() {
    if (!this.rawCameraTrack || this.screenSharing) return;
    this.effectsPipeline.setEffect(this.videoEffect);
    this.effectsPipeline.setHorizontalFlip(this.hardwareUnflip);
    if (this.effectsPipeline.isActive()) {
      const processedTrack = await this.effectsPipeline.attachSourceTrack(this.rawCameraTrack);
      if (processedTrack) {
        await this._replaceOutgoingVideoTrack(processedTrack, this.lowData ? 'camera_low' : 'camera_hd');
        return;
      }
    }
    this.effectsPipeline.stop();
    await this._replaceOutgoingVideoTrack(this.rawCameraTrack, this.lowData ? 'camera_low' : 'camera_hd');
  }

  async setVideoEffect(effectId) {
    this.videoEffect = normalizeVideoEffectId(effectId);
    if (this.mode === 'video' && !this.screenSharing && this.rawCameraTrack) {
      await this._rebuildCameraEffectTrack();
    }
    this._setState(this.state);
    return this.videoEffect;
  }

  async toggleHardwareUnflip() {
    this.hardwareUnflip = !this.hardwareUnflip;
    if (this.mode === 'video' && !this.screenSharing && this.rawCameraTrack) {
      await this._rebuildCameraEffectTrack();
    }
    this._setState(this.state);
    return this.hardwareUnflip;
  }

  async toggleScreenShare() {
    if (this.screenSharing) {
      await this.stopScreenShare();
      return false;
    }
    if (typeof navigator === 'undefined' || !navigator.mediaDevices?.getDisplayMedia) {
      throw new Error('Bu tarayıcıda veya cihazda ekran paylaşımı desteklenmiyor.');
    }
    const screenStream = await navigator.mediaDevices.getDisplayMedia({
      video: {
        width: { ideal: 1920, max: 2560 },
        height: { ideal: 1080, max: 1440 },
        frameRate: { ideal: 30, max: 30 },
        cursor: 'always',
      },
      audio: false,
    });
    const sTrack = screenStream.getVideoTracks()[0];
    if (!sTrack) throw new Error('Ekran görüntüsü alınamadı.');
    if ('contentHint' in sTrack) {
      try { sTrack.contentHint = 'detail'; } catch { /* noop */ }
    }
    this.effectsPipeline.stop();
    this.screenTrack = sTrack;
    this.screenSharing = true;
    this.mode = 'video';
    this.camOff = false;
    sTrack.addEventListener('ended', () => {
      if (this.screenSharing) this.stopScreenShare().catch(() => {});
    }, { once: true });

    await this._replaceOutgoingVideoTrack(sTrack, 'screen_hd');
    this._setState(this.state);
    return true;
  }

  async stopScreenShare() {
    if (!this.screenSharing) return;
    this.screenSharing = false;
    if (this.screenTrack) {
      try { this.screenTrack.stop(); } catch { /* noop */ }
      this.screenTrack = null;
    }
    if (this.rawCameraTrack && this.rawCameraTrack.readyState === 'live') {
      await this._rebuildCameraEffectTrack();
    } else if (this.localStream) {
      this.localStream.getVideoTracks().forEach((tr) => this.localStream.removeTrack(tr));
      this.onStreamsChange({ localStream: this.localStream, remoteStream: this.remoteStream, screenSharing: false });
    }
    this._setState(this.state);
  }

  async switchCamera() {
    if (this.mode !== 'video' || this.screenSharing || typeof navigator === 'undefined' || !navigator.mediaDevices?.getUserMedia) {
      return this.facingMode;
    }
    const nextFacing = this.facingMode === 'user' ? 'environment' : 'user';
    try {
      const nextStream = await navigator.mediaDevices.getUserMedia({
        audio: false,
        video: this._buildCameraConstraints(nextFacing),
      });
      const newVideoTrack = nextStream.getVideoTracks()[0];
      if (!newVideoTrack) return this.facingMode;
      if ('contentHint' in newVideoTrack) {
        try { newVideoTrack.contentHint = 'motion'; } catch { /* noop */ }
      }
      newVideoTrack.enabled = !this.camOff;
      if (this.rawCameraTrack) {
        try { this.rawCameraTrack.stop(); } catch { /* noop */ }
      }
      this.rawCameraTrack = newVideoTrack;
      this.facingMode = nextFacing;
      await this._rebuildCameraEffectTrack();
      this._setState(this.state, { facingMode: this.facingMode });
      return this.facingMode;
    } catch {
      return this.facingMode;
    }
  }

  hangup(myId, myName, notifyPeer = true, reason = 'local_hangup') {
    if (notifyPeer && this.callId) {
      this.sendSignal(createSignalPayload(this.state === CALL_STATES.RINGING ? 'reject' : 'hangup', {
        callId: this.callId,
        roomId: this.roomId,
        fromId: myId,
        fromName: myName,
        mode: this.mode,
      }));
    }
    this._cleanup();
    this._setState(CALL_STATES.IDLE, { reason });
  }

  _cleanup() {
    this._clearReconnectTimers();
    this._clearTuningAndStatsTimers();
    this._iceRestartAttempts = 0;
    this.reconnecting = false;
    this.isInitiator = false;
    this.effectsPipeline.stop();
    if (this.pc) {
      try { this.pc.close(); } catch { /* noop */ }
      this.pc = null;
    }
    if (this.screenTrack) {
      try { this.screenTrack.stop(); } catch { /* noop */ }
      this.screenTrack = null;
    }
    if (this.rawCameraTrack) {
      try { this.rawCameraTrack.stop(); } catch { /* noop */ }
      this.rawCameraTrack = null;
    }
    if (this.localStream) {
      this.localStream.getTracks().forEach((tr) => tr.stop());
      this.localStream = null;
    }
    this.remoteStream = null;
    this.pendingOffer = null;
    this.pendingCandidates = [];
    this.remoteDescSet = false;
    this.screenSharing = false;
    this.videoEffect = 'none';
    this.hardwareUnflip = false;
    this.callId = null;
    this.roomId = null;
    this.startedAt = null;
    this.onStreamsChange({ localStream: null, remoteStream: null, screenSharing: false });
  }
}
