/**
 * Quantro WebRTC Encrypted Audio & Video Call Manager
 * Uses DTLS-SRTP transport encryption + Supabase Realtime Broadcast signaling.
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

export function createSignalPayload(type, { callId, fromId, fromName, mode = 'audio', sdp = null, candidate = null }) {
  return {
    type, // 'offer' | 'answer' | 'ice' | 'hangup' | 'reject'
    callId,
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

    this.state = CALL_STATES.IDLE;
    this.callId = null;
    this.mode = 'audio';
    this.peerName = '';
    this.pc = null;
    this.localStream = null;
    this.remoteStream = null;
    this.pendingOffer = null;
    this.micMuted = false;
    this.camOff = false;
    this.startedAt = null;
  }

  _setState(next, meta = {}) {
    this.state = next;
    this.onStateChange(next, {
      callId: this.callId,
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
    try {
      return await navigator.mediaDevices.getUserMedia({
        audio: true,
        video: mode === 'video' ? { facingMode: 'user', width: { ideal: 1280 }, height: { ideal: 720 } } : false,
      });
    } catch {
      // Fallback to audio-only if camera unavailable
      if (mode === 'video') {
        try { return await navigator.mediaDevices.getUserMedia({ audio: true, video: false }); } catch { return null; }
      }
      return null;
    }
  }

  _initPeerConnection(myId, myName) {
    this.pc = this.rtcFactory({ iceServers: DEFAULT_ICE_SERVERS });
    this.remoteStream = typeof MediaStream !== 'undefined' ? new MediaStream() : null;

    this.pc.onicecandidate = (ev) => {
      if (ev.candidate) {
        this.sendSignal(createSignalPayload('ice', {
          callId: this.callId,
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

  async startCall({ myId, myName, peerName, mode = 'audio', demoMode = false }) {
    if (this.state !== CALL_STATES.IDLE) return;
    this.callId = `call-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    this.mode = mode;
    this.peerName = peerName || 'Karşı Taraf';
    this.micMuted = false;
    this.camOff = mode !== 'video';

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
      this.mode = signal.mode || 'audio';
      this.peerName = signal.fromName || 'Gelen Arama';
      this.pendingOffer = signal.sdp;
      this._setState(CALL_STATES.RINGING, { incoming: true });
      return;
    }

    if (signal.type === 'answer' && this.pc && signal.callId === this.callId) {
      await this.pc.setRemoteDescription(signal.sdp);
      this.startedAt = Date.now();
      this._setState(CALL_STATES.CONNECTED);
      return;
    }

    if (signal.type === 'ice' && this.pc && signal.callId === this.callId && signal.candidate) {
      try { await this.pc.addIceCandidate(signal.candidate); } catch { /* ignore late ICE */ }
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
    const answer = await this.pc.createAnswer();
    await this.pc.setLocalDescription(answer);
    this.pendingOffer = null;

    this.sendSignal(createSignalPayload('answer', {
      callId: this.callId,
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

  hangup(myId, myName, notifyPeer = true) {
    if (notifyPeer && this.callId) {
      this.sendSignal(createSignalPayload(this.state === CALL_STATES.RINGING ? 'reject' : 'hangup', {
        callId: this.callId,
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
    this.callId = null;
    this.startedAt = null;
    this.onStreamsChange({ localStream: null, remoteStream: null });
  }
}
