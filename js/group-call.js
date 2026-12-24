/**
 * Quantro Messenger v26.5 — Group Mesh WebRTC Conference Call Manager (Up to 6 Participants)
 * Reuses /api/realtime signaling + Cloudflare Global Anycast TURN.
 * Zero external deps · Independently testable state machine.
 */

export const GROUP_CALL_MAX_PEERS = 6;

export class GroupCallManager {
  constructor({ sendSignal, fetchIceConfig, onParticipantsChange, onStateChange } = {}) {
    this.sendSignal = sendSignal || (async () => {});
    this.fetchIceConfig = fetchIceConfig || (async () => ({ iceServers: [{ urls: 'stun:stun.cloudflare.com:3478' }] }));
    this.onParticipantsChange = onParticipantsChange || (() => {});
    this.onStateChange = onStateChange || (() => {});

    this.roomId = null;
    this.myId = null;
    this.myName = '';
    this.callType = 'audio';
    this.active = false;
    this.muted = false;
    this.camOff = false;
    this.localStream = null;
    this.iceServers = [];
    this.peers = new Map(); // peerId -> { pc, name, stream, pendingIce: [] }
  }

  getParticipantList() {
    const list = [];
    if (this.active) {
      list.push({ id: this.myId || 'me', name: this.myName || 'Siz', self: true, stream: this.localStream, muted: this.muted, camOff: this.camOff });
    }
    for (const [peerId, entry] of this.peers.entries()) {
      list.push({ id: peerId, name: entry.name || 'Katılımcı', self: false, stream: entry.stream || null });
    }
    return list;
  }

  async join({ roomId, myId, myName, callType = 'audio', memberPeers = [] }) {
    if (this.active) this.leave();
    this.roomId = roomId;
    this.myId = myId;
    this.myName = myName || 'Siz';
    this.callType = callType === 'video' ? 'video' : 'audio';
    this.muted = false;
    this.camOff = this.callType !== 'video';

    const iceCfg = await this.fetchIceConfig().catch(() => ({ iceServers: [{ urls: 'stun:stun.cloudflare.com:3478' }] }));
    this.iceServers = iceCfg?.iceServers || [{ urls: 'stun:stun.cloudflare.com:3478' }];

    if (typeof navigator !== 'undefined' && navigator.mediaDevices?.getUserMedia) {
      this.localStream = await navigator.mediaDevices.getUserMedia({
        audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
        video: this.callType === 'video' ? { width: { ideal: 640 }, height: { ideal: 480 }, frameRate: { ideal: 24 } } : false,
      });
    }

    this.active = true;
    this.onStateChange({ active: true, roomId: this.roomId, callType: this.callType, count: 1 });
    this.onParticipantsChange(this.getParticipantList());

    // Send mesh offers to up to (GROUP_CALL_MAX_PEERS - 1) other group members
    const targets = (memberPeers || [])
      .filter((m) => m && (m.user_id || m.id) && (m.user_id || m.id) !== myId)
      .slice(0, GROUP_CALL_MAX_PEERS - 1);

    for (const target of targets) {
      const peerId = target.user_id || target.id;
      await this.connectToPeer(peerId, target.display_name || 'Üye', true);
    }
    return { joined: true, peerTargets: targets.length };
  }

  async connectToPeer(peerId, peerName = 'Katılımcı', initiator = false) {
    if (!this.active || !peerId || peerId === this.myId) return null;
    if (this.peers.size >= GROUP_CALL_MAX_PEERS - 1 && !this.peers.has(peerId)) return null;

    let entry = this.peers.get(peerId);
    if (!entry) {
      const pc = typeof RTCPeerConnection === 'function'
        ? new RTCPeerConnection({ iceServers: this.iceServers })
        : null;
      entry = { pc, name: peerName, stream: null, pendingIce: [] };
      this.peers.set(peerId, entry);

      if (pc) {
        if (this.localStream) {
          for (const track of this.localStream.getTracks()) {
            pc.addTrack(track, this.localStream);
          }
        }
        pc.ontrack = (ev) => {
          entry.stream = ev.streams?.[0] || null;
          this.onParticipantsChange(this.getParticipantList());
        };
        pc.onicecandidate = (ev) => {
          if (ev.candidate && this.roomId) {
            this.sendSignal({
              room_id: this.roomId,
              signal_type: 'ice',
              payload: { groupMesh: true, targetPeerId: peerId, fromName: this.myName, candidate: ev.candidate },
            }).catch(() => {});
          }
        };
        pc.onconnectionstatechange = () => {
          if (pc.connectionState === 'failed' || pc.connectionState === 'closed') {
            this.removePeer(peerId);
          }
        };
      }
      this.onParticipantsChange(this.getParticipantList());
    }

    if (initiator && entry.pc) {
      const offer = await entry.pc.createOffer();
      await entry.pc.setLocalDescription(offer);
      await this.sendSignal({
        room_id: this.roomId,
        signal_type: 'offer',
        payload: { groupMesh: true, targetPeerId: peerId, fromName: this.myName, callType: this.callType, sdp: offer },
      }).catch(() => {});
    }
    return entry;
  }

  async handleSignal({ senderId, signalType, payload }) {
    if (!this.active || !payload?.groupMesh || !senderId || senderId === this.myId) return false;
    if (payload.targetPeerId && payload.targetPeerId !== this.myId) return false;

    if (signalType === 'hangup') {
      this.removePeer(senderId);
      return true;
    }

    const entry = await this.connectToPeer(senderId, payload.fromName || 'Katılımcı', false);
    if (!entry?.pc) return false;

    if (signalType === 'offer' && payload.sdp) {
      await entry.pc.setRemoteDescription(payload.sdp);
      for (const c of entry.pendingIce.splice(0)) await entry.pc.addIceCandidate(c).catch(() => {});
      const answer = await entry.pc.createAnswer();
      await entry.pc.setLocalDescription(answer);
      await this.sendSignal({
        room_id: this.roomId,
        signal_type: 'answer',
        payload: { groupMesh: true, targetPeerId: senderId, fromName: this.myName, sdp: answer },
      }).catch(() => {});
      return true;
    }

    if (signalType === 'answer' && payload.sdp) {
      await entry.pc.setRemoteDescription(payload.sdp);
      for (const c of entry.pendingIce.splice(0)) await entry.pc.addIceCandidate(c).catch(() => {});
      return true;
    }

    if (signalType === 'ice' && payload.candidate) {
      if (entry.pc.remoteDescription) {
        await entry.pc.addIceCandidate(payload.candidate).catch(() => {});
      } else {
        entry.pendingIce.push(payload.candidate);
      }
      return true;
    }
    return false;
  }

  toggleMute() {
    this.muted = !this.muted;
    this.localStream?.getAudioTracks?.().forEach((t) => { t.enabled = !this.muted; });
    this.onParticipantsChange(this.getParticipantList());
    return this.muted;
  }

  toggleCamera() {
    this.camOff = !this.camOff;
    this.localStream?.getVideoTracks?.().forEach((t) => { t.enabled = !this.camOff; });
    this.onParticipantsChange(this.getParticipantList());
    return this.camOff;
  }

  removePeer(peerId) {
    const entry = this.peers.get(peerId);
    if (!entry) return;
    try { entry.pc?.close?.(); } catch { /* noop */ }
    this.peers.delete(peerId);
    this.onParticipantsChange(this.getParticipantList());
  }

  leave() {
    const prevRoom = this.roomId;
    if (this.active && prevRoom) {
      this.sendSignal({
        room_id: prevRoom,
        signal_type: 'hangup',
        payload: { groupMesh: true, fromName: this.myName },
      }).catch(() => {});
    }
    for (const [, entry] of this.peers.entries()) {
      try { entry.pc?.close?.(); } catch { /* noop */ }
    }
    this.peers.clear();
    try { this.localStream?.getTracks?.().forEach((t) => t.stop()); } catch { /* noop */ }
    this.localStream = null;
    this.active = false;
    this.roomId = null;
    this.onParticipantsChange([]);
    this.onStateChange({ active: false, roomId: null, callType: 'audio', count: 0 });
  }
}
