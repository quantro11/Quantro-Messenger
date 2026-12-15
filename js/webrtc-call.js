/**
 * Quantro WebRTC Encrypted Audio & Video Call Manager (v8.0)
 * - Uses DTLS-SRTP transport encryption + Zero-Trust BFF signaling (/api/realtime).
 * - Supports dynamic STUN/TURN servers, IP privacy (relay policy), low-data mode,
 *   cross-room incoming call ringing, and early ICE candidate queueing.
 */

export const CALL_STATES = {
  IDLE: 'idle',
  CALLING: 'calling',
  RINGING: 'ringing',
  CONNECTED: 'connected',
  ENDED: 'ended',
};

const DEFAULT_ICE_SERVERS = [
  { urls: 'stun:stun.l.google.com:19302' },
  { urls: 'stun:stun1.l.google.com:19302' },
];

export function createSignalPayload(type, { callId, roomId = null, fromId, fromName, mode = 'audio', sdp = null, candidate = null }) {
  return {
    type, // 'offer' | 'answer' | 'ice' | 'hangup' | 'reject'
    callId,
    roomId,
    fromId,
    fromName,
    mode,
    sdp,
    candidate,
    sentAt: new Date().toISOString(),
  };
}

export class WebRtcCallManager {
  constructor({ sendSignal, onStateChange, onStreamsChange, rtcFactory = null } = {}) {
    this.sendSignal = sendSignal || (() => {});
    this.onStateChange = onStateChange || (() => {});
    this.onStreamsChange = onStreamsChange || (() => {});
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
    this.remoteStream = null;
    this.pendingOffer = null;
    this.pendingCandidates = [];
    this.remoteDescSet = false;
    this.micMuted = false;
    this.camOff = false;
    this.facingMode = 'user';
    this.mirrorLocalVideo = false;
    this.startedAt = null;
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
      startedAt: this.startedAt,
      ...meta,
    });
  }

  async _acquireMedia(mode) {
    if (typeof navigator === 'undefined' || !navigator.mediaDevices?.getUserMedia) {
      return null;
    }
    const videoConstraints = this.lowData
      ? { facingMode: this.facingMode || 'user', width: { ideal: 480 }, height: { ideal: 360 }, frameRate: { ideal: 15, max: 20 } }
      : { facingMode: this.facingMode || 'user', width: { ideal: 1280 }, height: { ideal: 720 } };
    try {
      return await navigator.mediaDevices.getUserMedia({
        audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
        video: mode === 'video' ? videoConstraints : false,
      });
    } catch {
      if (mode === 'video') {
        try { return await navigator.mediaDevices.getUserMedia({ audio: true, video: false }); } catch { return null; }
      }
      return null;
    }
  }

  _initPeerConnection(myId, myName) {
    const cfg = { iceServers: this.iceServers };
    if (this.protectIp && this.hasTurn) {
      cfg.iceTransportPolicy = 'relay';
    }
    this.pc = this.rtcFactory(cfg);
    this.remoteDescSet = false;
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
      if (this.remoteStream && ev.streams && ev.streams[0]) {
        ev.streams[0].getTracks().forEach((tr) => this.remoteStream.addTrack(tr));
        this.onStreamsChange({ localStream: this.localStream, remoteStream: this.remoteStream });
      }
    };

    this.pc.onconnectionstatechange = () => {
      const s = this.pc?.connectionState;
      if (s === 'connected') {
        this.startedAt = Date.now();
        this._setState(CALL_STATES.CONNECTED);
      } else if (s === 'failed' || s === 'disconnected' || s === 'closed') {
        this.hangup(myId, myName, false);
      }
    };

    if (this.localStream) {
      this.localStream.getTracks().forEach((track) => this.pc.addTrack(track, this.localStream));
    }
  }

  async _flushPendingCandidates() {
    if (!this.pc || !this.remoteDescSet) return;
    const queued = this.pendingCandidates.splice(0);
    for (const c of queued) {
      try { await this.pc.addIceCandidate(c); } catch { /* ignore stale ICE */ }
    }
  }

  async startCall({ myId, myName, peerName, roomId = null, mode = 'audio', demoMode = false }) {
    if (this.state !== CALL_STATES.IDLE) return;
    this.callId = `call-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    this.roomId = roomId;
    this.mode = mode;
    this.peerName = peerName || 'Karşı Taraf';
    this.micMuted = false;
    this.camOff = mode !== 'video';
    this.pendingCandidates = [];

    this.localStream = await this._acquireMedia(mode);
    this.onStreamsChange({ localStream: this.localStream, remoteStream: null });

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

    const offer = await this.pc.createOffer();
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
      if (this.state !== CALL_STATES.IDLE) return;
      this.callId = signal.callId;
      this.roomId = signal.roomId || this.roomId;
      this.mode = signal.mode || 'audio';
      this.peerName = signal.fromName || 'Gelen Arama';
      this.pendingOffer = signal.sdp;
      this.pendingCandidates = [];
      this._setState(CALL_STATES.RINGING, { incoming: true });
      return;
    }

    if (signal.type === 'answer' && this.pc && signal.callId === this.callId) {
      await this.pc.setRemoteDescription(signal.sdp);
      this.remoteDescSet = true;
      await this._flushPendingCandidates();
      this.startedAt = Date.now();
      this._setState(CALL_STATES.CONNECTED);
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
    this.onStreamsChange({ localStream: this.localStream, remoteStream: null });

    this._initPeerConnection(myId, myName);
    await this.pc.setRemoteDescription(this.pendingOffer);
    this.remoteDescSet = true;
    await this._flushPendingCandidates();

    const answer = await this.pc.createAnswer();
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
    this._setState(this.state);
    return this.camOff;
  }

  async switchCamera() {
    if (this.mode !== 'video' || typeof navigator === 'undefined' || !navigator.mediaDevices?.getUserMedia) {
      return this.facingMode;
    }
    const nextFacing = this.facingMode === 'user' ? 'environment' : 'user';
    try {
      const nextStream = await navigator.mediaDevices.getUserMedia({
        audio: false,
        video: this.lowData
          ? { facingMode: { ideal: nextFacing }, width: { ideal: 480 }, height: { ideal: 360 }, frameRate: { ideal: 15, max: 20 } }
          : { facingMode: { ideal: nextFacing }, width: { ideal: 1280 }, height: { ideal: 720 } },
      });
      const newVideoTrack = nextStream.getVideoTracks()[0];
      if (!newVideoTrack) return this.facingMode;
      newVideoTrack.enabled = !this.camOff;
      if (this.localStream) {
        const oldTracks = this.localStream.getVideoTracks();
        oldTracks.forEach((tr) => {
          this.localStream.removeTrack(tr);
          tr.stop();
        });
        this.localStream.addTrack(newVideoTrack);
      } else {
        this.localStream = nextStream;
      }
      if (this.pc) {
        const sender = this.pc.getSenders().find((s) => s.track && s.track.kind === 'video');
        if (sender) await sender.replaceTrack(newVideoTrack);
      }
      this.facingMode = nextFacing;
      this.onStreamsChange({ localStream: this.localStream, remoteStream: this.remoteStream });
      this._setState(this.state, { facingMode: this.facingMode });
      return this.facingMode;
    } catch {
      return this.facingMode;
    }
  }

  hangup(myId, myName, notifyPeer = true) {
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
    this._setState(CALL_STATES.IDLE);
  }

  _cleanup() {
    if (this.pc) {
      try { this.pc.close(); } catch { /* noop */ }
      this.pc = null;
    }
    if (this.localStream) {
      this.localStream.getTracks().forEach((tr) => tr.stop());
      this.localStream = null;
    }
    this.remoteStream = null;
    this.pendingOffer = null;
    this.pendingCandidates = [];
    this.remoteDescSet = false;
    this.callId = null;
    this.roomId = null;
    this.startedAt = null;
    this.onStreamsChange({ localStream: null, remoteStream: null });
  }
}
