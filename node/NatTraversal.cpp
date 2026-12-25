/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

#include "NatTraversal.hpp"
#include "Node.hpp"
#include "Peer.hpp"
#include "Topology.hpp"

#include <algorithm>
#include <random>

namespace ZeroTier {
namespace {
constexpr uint32_t Magic = 0x4e543401; // NT4, version 1
constexpr unsigned int MessageSize = 34;
constexpr uint32_t StunCookie = 0x2112a442;
constexpr int64_t HintLife = 30000;
constexpr int64_t SampleLife = 600000;
constexpr unsigned int Batch = 6;
constexpr unsigned int MaxAddresses = 8;
constexpr unsigned int RttUnitMs = 4;
constexpr uint8_t UnknownRtt = 255;

uint8_t relayRtt(const Path& path)
{
	const auto ms = path.latency();
	return ms == 0xffff ? UnknownRtt : (uint8_t)std::min(254u, (ms + RttUnitMs / 2) / RttUnitMs);
}

int64_t startDelay(const Path& path, uint8_t remote)
{
	const auto local = relayRtt(path);
	if (local == UnknownRtt) {
		return remote == UnknownRtt ? 0 : remote * RttUnitMs;
	}
	return remote == UnknownRtt ? local * RttUnitMs : (local + remote) * RttUnitMs / 2;
}

bool recent(int64_t now, int64_t then, int64_t limit)
{
	return then > 0 && now >= then && now - then < limit;
}

bool publicV4(const InetAddress& address)
{
	return address.isV4() && address.ipScope() == InetAddress::IP_SCOPE_GLOBAL && address.port();
}

bool usablePort(int port)
{
	return port >= 1024 && port <= 65535 && port != 1900 && port != 5353 && port != 11211;
}
}

void NatTraversal::configure(Transport* transport, bool extraSockets)
{
	if (_transport != transport || _extraSockets != extraSockets) {
		reset();
		_transport = transport;
		_extraSockets = extraSockets;
	}
}

void NatTraversal::reset()
{
	if (active()) {
		finish(_node.now(), false);
	}
	for (const auto& connection : _connections) {
		release(connection);
	}
	Mutex::Lock lock(_connectionsLock);
	_connections.clear();
	_candidates.clear();
	_samples.clear();
}

void NatTraversal::release(const Connection& connection)
{
	const auto peer = _node.RR->topology->getPeerNoCache(connection.peer);
	if (peer) {
		peer->removePath(connection.route.socket, connection.route.address);
	}
	if (connection.route.socket < -1) {
		_transport->closeSocket(connection.route.socket);
	}
}

bool NatTraversal::pinned(int64_t socket, const InetAddress& remote) const
{
	Mutex::Lock lock(_connectionsLock);
	for (const auto& c : _connections) {
		if (c.route.socket == socket && c.route.address == remote) {
			return true;
		}
	}
	return false;
}

bool NatTraversal::temporary(int64_t socket) const
{
	return socket < -1 &&
		std::find(_session.sockets.begin(), _session.sockets.end(), socket) != _session.sockets.end();
}

bool NatTraversal::Session::hasAddress(const InetAddress& address) const
{
	return std::any_of(endpoints.begin(), endpoints.end(), [&](const Endpoint& endpoint) { return endpoint.address.ipsEqual(address); });
}

bool NatTraversal::Session::hasOtherPath(const Peer& peer, int64_t now) const
{
	return peer.hasLivePath(now) && !(verified && peer.hasLivePath(now, chosen.socket, chosen.address));
}

bool NatTraversal::allowDatagram(int64_t socket, const InetAddress& from, const void* data, unsigned int len) const
{
	if (socket >= -1) {
		return true;
	}
	const auto* bytes = static_cast<const uint8_t*>(data);
	if (len < ZT_PROTO_MIN_FRAGMENT_LENGTH || len > ZT_PROTO_MAX_PACKET_LENGTH ||
		Address(bytes + ZT_PACKET_IDX_DEST, ZT_ADDRESS_LENGTH) != _node.identity().address()) {
		return false;
	}
	for (const auto& c : _connections) {
		if (c.route.socket == socket) {
			return c.route.address == from && (bytes[ZT_PACKET_FRAGMENT_IDX_FRAGMENT_INDICATOR] == ZT_PACKET_FRAGMENT_INDICATOR ||
				(len >= ZT_PROTO_MIN_PACKET_LENGTH && Address(bytes + ZT_PACKET_IDX_SOURCE, ZT_ADDRESS_LENGTH) == c.peer));
		}
	}
	if (_session.verified && socket == _session.chosen.socket && from == _session.chosen.address) {
		if (bytes[ZT_PACKET_FRAGMENT_IDX_FRAGMENT_INDICATOR] == ZT_PACKET_FRAGMENT_INDICATOR) {
			return true;
		}
		return len >= ZT_PROTO_MIN_PACKET_LENGTH && Address(bytes + ZT_PACKET_IDX_SOURCE, ZT_ADDRESS_LENGTH) == _session.peer &&
			Packet(data, len).isEncrypted();
	}
	if (!temporary(socket) || !_session.hasAddress(from) ||
		(len != ZT_PACKET_IDX_PAYLOAD + MessageSize && len != ZT_PROTO_VERB_OK_IDX_PAYLOAD + MessageSize)) {
		return false;
	}
	Packet packet(data, len);
	return packet.isEncrypted() && !packet.hops() && !packet.fragmented() && packet.source() == _session.peer;
}

bool NatTraversal::allowTemporary(void* tPtr, const Packet& packet, Peer& peer, const Path& path)
{
	if (!temporary(path.localSocket())) {
		return true;
	}
	// A direct frame can arrive before the final relay message, or replace a lost one.
	const auto& s = _session;
	return s.verified && s.chosen.matches(path) && peer.address() == s.peer && !packet.hops() && packet.isEncrypted() &&
		(packet.verb() == Packet::VERB_FRAME || packet.verb() == Packet::VERB_EXT_FRAME) &&
		packet.payloadLength() >= 8 && packet.at<uint64_t>(ZT_PACKET_IDX_PAYLOAD) == s.network &&
		recent(_node.now(), s.start, Duration) && eligible(peer, s.network) && activate(tPtr, peer);
}

bool NatTraversal::activate(void* tPtr, Peer& peer)
{
	auto& s = _session;
	if (!_node.shouldUsePathForZeroTierTraffic(tPtr, s.peer, s.chosen.socket, s.chosen.address)) {
		return false;
	}
	s.confirmed = _node.now();
	{
		Mutex::Lock lock(_connectionsLock);
		_connections.push_back({s.peer, s.network, s.chosen});
	}
	peer.received(tPtr, s.verified, 0, s.replyId, MessageSize + 9, Packet::VERB_OK, s.requestId, Packet::VERB_ECHO, false, s.network, ZT_QOS_NO_FLOW);
	closeUnusedSockets();
	return true;
}

void NatTraversal::observe(const Observation& sample)
{
	// A repeated destination can reuse its old mapping. Count it only once.
	_samples.erase(std::remove_if(_samples.begin(), _samples.end(), [&](const Observation& old) {
		return !recent(_node.now(), old.time, SampleLife) ||
			(old.socket == sample.socket && old.destination == sample.destination && old.time <= sample.time);
	}), _samples.end());
	for (const auto& old : _samples) {
		if (old.socket == sample.socket && old.destination == sample.destination) {
			return;
		}
	}
	if (_samples.size() == 128) {
		_samples.erase(_samples.begin());
	}
	_samples.insert(std::upper_bound(_samples.begin(), _samples.end(), sample.time,
		[](int64_t time, const Observation& item) { return time < item.time; }), sample);
}

void NatTraversal::observeRoot(const Path& path, const InetAddress& external, int64_t sent)
{
	if (path.localSocket() > 0 && publicV4(path.address()) && publicV4(external) && recent(_node.now(), sent, HintLife)) {
		observe({path.localSocket(), sent, path.address(), external});
	}
}

NatTraversal::Mapping NatTraversal::estimate(int64_t now) const
{
	int ports[3] = {};
	unsigned int count = 0;
	InetAddress external;
	bool multipleIPs = false;
	for (auto i = _samples.rbegin(); i != _samples.rend() && count < 3; ++i) {
		if (i->socket != _session.relay.socket || !recent(now, i->time, SampleLife)) {
			continue;
		}
		if (!count) {
			external = i->external;
		}
		else if (!external.ipsEqual(i->external)) {
			multipleIPs = true;
		}
		ports[count++] = i->external.port();
	}
	if (count != 3 || !usablePort(ports[0])) {
		return {};
	}
	// Ports from different public addresses do not form one allocation sequence.
	if (multipleIPs) {
		return {Random, ports[0], 0};
	}
	const int delta = ports[0] - ports[1];
	if (delta == ports[1] - ports[2]) {
		if (!delta) {
			return {Stable, ports[0], 0};
		}
		if (std::abs(delta) <= 16 && usablePort(ports[0] + delta)) {
			return {Sequential, ports[0] + delta, delta};
		}
	}
	const auto range = std::minmax_element(std::begin(ports), std::end(ports));
	return {*range.second - *range.first <= 128 ? Clustered : Random, ports[0], 0};
}

NatTraversal::Candidate* NatTraversal::candidate(const Address& peer)
{
	if (_candidates.size() >= 128 && !_candidates.count(peer)) {
		return nullptr;
	}
	return &_candidates[peer];
}

void NatTraversal::introduce(const Address& peer, const Address& root, const SharedPtr<Path>& path, const InetAddress& endpoint)
{
	if (!publicV4(endpoint) || !usablePort(endpoint.port()) || path->localSocket() <= 0 || !publicV4(path->address()) ||
		endpoint.ipsEqual(path->address()) || peer.isReserved() || peer == _node.identity().address() ||
		_node.RR->topology->role(peer) != ZT_PEER_ROLE_LEAF) {
		return;
	}
	auto c = candidate(peer);
	if (!c) {
		return;
	}
	const auto now = _node.now();
	auto& reports = c->reports;
	reports.erase(std::remove_if(reports.begin(), reports.end(), [&](const Introduction& report) {
		return !recent(now, report.time, HintLife) || report.endpoint.ipsEqual(endpoint);
	}), reports.end());
	if (reports.size() == MaxAddresses) {
		reports.erase(reports.begin());
	}
	reports.push_back({root, endpoint, now});
	if (_session.peer == peer) {
		// Keep control traffic on the original relay while collecting other addresses.
		if (_session.probing && !_session.chosen.socket) {
			addEndpoint(reports.back(), now);
		}
		return;
	}
	if (c->endpoint && !c->endpoint.ipsEqual(endpoint)) {
		c->retry = 0;
		c->failures = 0;
	}
	c->root = root;
	c->relay = path;
	c->endpoint = endpoint;
	c->introduced = now;
}

void NatTraversal::relayed(const Address& peer, uint64_t network)
{
	if (auto c = candidate(peer)) {
		if (c->network != network || !recent(_node.now(), c->lastFrame, HintLife)) {
			c->firstFrame = _node.now();
		}
		c->network = network;
		c->lastFrame = _node.now();
	}
}

bool NatTraversal::eligible(const Peer& peer, uint64_t network) const
{
	if (!_node.online() || _node.lowBandwidthModeEnabled() || _node.bondController()->inUse() ||
		_node.RR->topology->amUpstream() || _node.RR->topology->isUpstream(peer.identity())) {
		return false;
	}
	const auto net = _node.network(network);
	if (!net || !net->authorizedMember(peer.identity())) {
		return false;
	}
	for (const auto& joined : _node.allNetworks()) {
		if (joined->controller() == peer.address()) {
			return false;
		}
	}
	return true;
}

bool NatTraversal::sharedAddress(const InetAddress& endpoint, int64_t now) const
{
	return std::any_of(_samples.begin(), _samples.end(), [&](const Observation& sample) {
		return recent(now, sample.time, SampleLife) && sample.external.ipsEqual(endpoint);
	});
}

bool NatTraversal::localAddress(const InetAddress& endpoint, int64_t now) const
{
	for (const auto& local : _node.directPaths()) {
		if (local.ipsEqual(endpoint)) {
			return true;
		}
	}
	return sharedAddress(endpoint, now);
}

void NatTraversal::addEndpoint(const Introduction& report, int64_t now)
{
	auto& s = _session;
	if (s.endpoints.size() < MaxAddresses && recent(now, report.time, HintLife) &&
		_node.RR->topology->role(report.root) != ZT_PEER_ROLE_LEAF &&
		!s.hasAddress(report.endpoint) && !localAddress(report.endpoint, now)) {
		s.endpoints.push_back({report.endpoint});
	}
}

bool NatTraversal::canStart(const Peer& peer, const Candidate& c, int64_t now) const
{
	if (!recent(now, c.introduced, HintLife) || !c.relay || peer.hasLivePath(now) || !eligible(peer, c.network)) {
		return false;
	}
	const auto root = _node.RR->topology->getPeerNoCache(c.root);
	if (!root || !_node.RR->topology->isUpstream(root->identity()) ||
		!root->hasLivePath(now, c.relay->localSocket(), c.relay->address())) {
		return false;
	}
	return !localAddress(c.endpoint, now);
}

void NatTraversal::start(const Address& peer, const Candidate& c, int64_t now)
{
	auto& s = _session;
	s.peer = peer;
	s.network = c.network;
	s.start = now;
	s.readyToSend = peer < _node.identity().address() ? TimedReady : NoReady;
	s.relay = {c.relay->localSocket(), c.relay->address()};
	s.endpoints.push_back({c.endpoint});
	Utils::getSecureRandom(&s.localNonce, sizeof(s.localNonce));
}

void NatTraversal::finish(int64_t now, bool failed)
{
	auto& s = _session;
	auto& c = _candidates.at(s.peer);
	c.previousNonce = s.remoteNonce;
	c.firstFrame = c.lastFrame = 0;
	if (failed) {
		// During the retry delay, answer a peer's offer only after a new introduction.
		c.introduced = 0;
		c.retry = now + std::min(30000u, 5000u << c.failures);
		c.failures = std::min(3u, c.failures + 1);
	}
	else {
		c.retry = 0;
		c.failures = 0;
	}
	closeUnusedSockets();
	s = Session();
}

void NatTraversal::closeUnusedSockets()
{
	auto& s = _session;
	for (const auto socket : s.sockets) {
		if (!s.confirmed || socket != s.chosen.socket) {
			_transport->closeSocket(socket);
		}
	}
	s.sockets.clear();
}

bool NatTraversal::send(void* tPtr, const Route& route, const void* data, unsigned int len)
{
	auto& s = _session;
	if (s.sent >= PacketLimit || s.burst >= Batch + 2 || !recent(_node.now(), s.start, Duration) ||
		!_node.shouldUsePathForZeroTierTraffic(tPtr, s.peer, route.socket, route.address)) {
		return false;
	}
	++s.sent;
	++s.burst;
	return _transport->sendUdp(route.socket, route.address, data, len);
}

bool NatTraversal::request(void* tPtr, const Peer& peer, Kind kind, const Route& route)
{
	auto& s = _session;
	Packet packet(s.peer, _node.identity().address(), Packet::VERB_ECHO);
	const auto mapping = kind == Offer || kind == Agree ? Mapping{} : s.local;
	packet.append(Magic);
	packet.append((uint8_t)kind);
	packet.append((uint8_t)mapping.mode);
	packet.append((uint8_t)(mapping.step + 16));
	packet.append((uint8_t)(kind == TimedReady ? relayRtt(*_candidates.at(s.peer).relay) : 0));
	packet.append(s.network);
	packet.append(s.localNonce);
	packet.append(s.remoteNonce);
	packet.append((uint16_t)mapping.port);
	packet.armor(peer.key(), true, false, peer.aesKeysIfSupported(), peer.identity());
	if (!send(tPtr, route, packet.data(), packet.size())) {
		return false;
	}
	if (kind == Probe || kind == Confirm) {
		s.outstanding.emplace(packet.packetId(), Request{route, kind});
	}
	return true;
}

bool NatTraversal::handleEcho(void* tPtr, const Packet& packet, const SharedPtr<Peer>& peer, const SharedPtr<Path>& path)
{
	const bool reply = packet.verb() == Packet::VERB_OK;
	const unsigned int pos = reply ? ZT_PROTO_VERB_OK_IDX_PAYLOAD : ZT_PACKET_IDX_PAYLOAD;
	if (packet.size() != pos + MessageSize || packet.at<uint32_t>(pos) != Magic ||
		(reply && packet[ZT_PROTO_VERB_OK_IDX_IN_RE_VERB] != Packet::VERB_ECHO)) {
		return false;
	}

	const int64_t now = _node.now();
	const uint8_t kind = packet[pos + 4];
	const uint8_t mode = packet[pos + 5];
	const int step = (int)packet[pos + 6] - 16;
	const uint64_t network = packet.at<uint64_t>(pos + 8);
	const uint64_t sender = packet.at<uint64_t>(pos + 16);
	const uint64_t receiver = packet.at<uint64_t>(pos + 24);
	const int port = packet.at<uint16_t>(pos + 32);
	if (!packet.isEncrypted() || !sender || !network || (packet[pos + 7] && kind != TimedReady) || mode > Random || std::abs(step) > 16 ||
		(mode == Sequential) != (step != 0) || (mode == Unknown ? port != 0 : !usablePort(port))) {
		return true;
	}
	auto it = _candidates.find(peer->address());
	if (it == _candidates.end()) {
		return true;
	}
	auto& c = it->second;
	auto& s = _session;
	if (!active() && kind == Offer && !reply && packet.hops() && !receiver && mode == Unknown &&
		sender != c.previousNonce && c.relay == path && peer->recentlyRelayed(network, now)) {
		c.network = network;
		if (canStart(*peer, c, now)) {
			start(peer->address(), c, now);
		}
	}
	if (s.peer != peer->address() || network != s.network || !recent(now, s.start, Duration) || !eligible(*peer, network) ||
		(!s.confirmed && s.hasOtherPath(*peer, now))) {
		return true;
	}

	if (packet.hops()) {
		// A stock peer returns OK(ECHO) with our payload unchanged. Only a fresh
		// ECHO from the other peer can acknowledge our challenge.
		if (reply && kind == Offer && sender == s.localNonce && !s.remoteNonce && !receiver && s.relay.matches(*path)) {
			finish(now, true);
			return true;
		}
		if (reply || !s.relay.matches(*path) || sender == c.previousNonce || (s.remoteNonce && sender != s.remoteNonce) ||
			(kind == Offer ? receiver != 0 : receiver != s.localNonce) || s.confirmed) {
			return true;
		}
		if ((kind == Offer || kind == Agree) && mode == Unknown) {
			if (!s.remoteNonce) {
				s.remoteNonce = sender;
				s.nextControl = 0;
			}
			if (kind == Agree && !s.agreed) {
				s.agreed = now;
			}
		}
		else if (kind == Commit && s.probing && s.chosen.socket && sender == s.remoteNonce &&
			mode == s.remote.mode && port == s.remote.port && step == s.remote.step) {
			s.remoteVerified = true;
		}
		else if (s.agreed && sender == s.remoteNonce && !s.remoteReady) {
			if (kind == TimedReady && s.readyToSend == NoReady) {
				s.readyToSend = Start;
				s.startDelay = startDelay(*path, packet[pos + 7]);
			}
			else if (kind == Start && s.readyToSend == TimedReady && s.readySent) {
				s.readyToSend = NoReady;
			}
			else if (kind == Ready) {
				s.readyToSend = Ready;
				s.readySent = false;
			}
			else {
				return true;
			}
			s.remote = {static_cast<Mode>(mode), port, step};
			s.remoteReady = true;
			s.nextControl = 0;
		}
		return true;
	}

	if ((kind != Probe && kind != Confirm) || !s.probing || !s.hasAddress(path->address()) || !usablePort(path->address().port()) ||
		(path->localSocket() != s.relay.socket && !temporary(path->localSocket()) && !s.chosen.matches(*path))) {
		return true;
	}
	const bool selects = (s.local.mode == Stable) != (s.remote.mode == Stable) ? s.local.mode == Stable : _node.identity().address() < s.peer;
	if (s.chosen.socket && !s.chosen.matches(*path)) {
		return true;
	}
	if (reply) {
		const uint64_t id = packet.at<uint64_t>(ZT_PROTO_VERB_OK_IDX_IN_RE_PACKET_ID);
		const auto sent = s.outstanding.find(id);
		if (sender != s.localNonce || receiver != s.remoteNonce || s.confirmed || sent == s.outstanding.end() ||
			sent->second.kind != kind || !sent->second.route.matches(*path) || mode != s.local.mode || port != s.local.port || step != s.local.step ||
			!_node.shouldUsePathForZeroTierTraffic(tPtr, s.peer, path->localSocket(), path->address())) {
			return true;
		}
		if (kind == Probe) {
			if (selects) {
				s.chosen = sent->second.route;
			}
			return true;
		}
		if (!s.chosen.matches(*path)) {
			return true;
		}
		s.verified = path;
		s.replyId = packet.packetId();
		s.requestId = id;
		s.nextControl = 0;
	}
	else if (sender == s.remoteNonce && receiver == s.localNonce && mode == s.remote.mode && port == s.remote.port && step == s.remote.step &&
		path->rateGateEchoRequest(now)) {
		// Only one side selects a route. Crossed probes can arrive on different sockets.
		if (kind == Confirm && selects && !s.chosen.socket) {
			return true;
		}
		const Route from{path->localSocket(), path->address()};
		Packet ok(s.peer, _node.identity().address(), Packet::VERB_OK);
		ok.append((uint8_t)Packet::VERB_ECHO);
		ok.append(packet.packetId());
		ok.append(packet.field(pos, MessageSize), MessageSize);
		ok.armor(peer->key(), true, false, peer->aesKeysIfSupported(), peer->identity());
		if (send(tPtr, from, ok.data(), ok.size()) && !s.confirmed && (selects || kind == Confirm)) {
			s.chosen = from;
		}
	}
	return true;
}

bool NatTraversal::stunReply(int64_t socket, const InetAddress& from, const void* data, unsigned int len, int64_t now)
{
	const auto* bytes = static_cast<const uint8_t*>(data);
	if (len < 20 || bytes[0] != 1 || (bytes[1] != 1 && bytes[1] != 0x11) || memcmp(bytes + 4, "\x21\x12\xa4\x42", 4)) {
		return false;
	}
	// Keep delayed STUN traffic out of ZeroTier path discovery and TCP fallback.
	if (len > 1500 || socket != _session.relay.socket || !_session.agreed) {
		return true;
	}
	const Buffer<1500> message(data, len);
	for (auto& binding : _session.bindings) {
		if (binding.server != from) {
			continue;
		}
		if (binding.done || !recent(now, binding.sent, 2000) || message.at<uint16_t>(0) != 0x0101 ||
			message.at<uint16_t>(2) != len - 20 || memcmp(message.field(8, 12), binding.id.data(), 12)) {
			return true;
		}
		InetAddress external;
		for (unsigned int i = 20; i < len;) {
			if (len - i < 4) {
				return true;
			}
			const auto type = message.at<uint16_t>(i);
			const unsigned int size = message.at<uint16_t>(i + 2);
			const unsigned int padded = (size + 3) & ~3U;
			i += 4;
			if (padded > len - i) {
				return true;
			}
			if (type == 0x8028) {
				if (size != 4 || i + size != len) {
					return true;
				}
				uint32_t crc = 0xffffffff;
				for (unsigned int j = 0; j < i - 4; ++j) {
					crc ^= bytes[j];
					for (int bit = 0; bit < 8; ++bit) {
						crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320 : 0);
					}
				}
				if ((~crc ^ 0x5354554e) != message.at<uint32_t>(i)) {
					return true;
				}
			}
			else if (type == 0x0020 && size == 8 && message[i + 1] == 1 && !external) {
				const auto ip = Utils::hton(message.at<uint32_t>(i + 4) ^ StunCookie);
				external = InetAddress(ip, message.at<uint16_t>(i + 2) ^ (StunCookie >> 16));
			}
			else if (type < 0x8000 && type != 0x0001 && type != 0x0020) {
				return true;
			}
			i += padded;
		}
		if (publicV4(external)) {
			binding.done = true;
			observe({socket, binding.sent, from, external});
		}
		return true;
	}
	return true;
}

void NatTraversal::requestIntroductions(void* tPtr, const Peer& peer, int64_t now)
{
	// Relaying a packet through another root triggers its normal RENDEZVOUS exchange.
	auto& s = _session;
	const auto primary = _candidates.at(s.peer).root;
	for (const auto& address : _node.RR->topology->upstreamAddresses()) {
		if (address == primary) {
			continue;
		}
		const auto root = _node.RR->topology->getPeerNoCache(address);
		if (!root) {
			continue;
		}
		for (const auto& path : root->paths(now)) {
			if (path->localSocket() <= 0 || !publicV4(path->address()) || !root->hasActivePathTo(now, path->address())) {
				continue;
			}
			Packet packet(s.peer, _node.identity().address(), Packet::VERB_NOP);
			packet.armor(peer.key(), true, false, peer.aesKeysIfSupported(), peer.identity());
			send(tPtr, {path->localSocket(), path->address()}, packet.data(), packet.size());
			break;
		}
		if (s.burst >= Batch) {
			break;
		}
	}
}

void NatTraversal::discover(void* tPtr, int64_t now)
{
	auto& s = _session;
	if (s.resolving && now - s.agreed < 1800) {
		std::vector<InetAddress> servers;
		if (!_transport->stunServers(servers)) {
			return;
		}
		s.resolving = false;
		for (const auto& server : servers) {
			if (s.bindings.size() >= 4) {
				break;
			}
			if (publicV4(server) && std::none_of(s.bindings.begin(), s.bindings.end(), [&](const Binding& b) { return server.ipsEqual(b.server); })) {
				Binding b{};
				b.server = server;
				Utils::getSecureRandom(b.id.data(), b.id.size());
				s.bindings.push_back(b);
			}
		}
	}
	if (now - s.agreed < 2000) {
		for (auto& b : s.bindings) {
			if (!b.done && b.attempts < 3 && now >= b.nextSend) {
				Buffer<20> msg;
				msg.append((uint32_t)0x00010000);
				msg.append(StunCookie);
				msg.append(b.id.data(), 12);
				if (!b.sent) {
					b.sent = now;
				}
				b.nextSend = now + (b.attempts == 0 ? 500 : 1000);
				++b.attempts;
				send(tPtr, {s.relay.socket, b.server}, msg.data(), msg.size());
				return;
			}
		}
		if (std::any_of(s.bindings.begin(), s.bindings.end(), [](const Binding& b) { return !b.done; })) {
			return;
		}
	}
	s.local = estimate(now);
	s.classified = true;
	s.nextControl = 0;
}

void NatTraversal::schedule(int64_t now)
{
	auto& s = _session;
	s.probing = now + s.startDelay;
	const auto& reports = _candidates.at(s.peer).reports;
	for (auto it = reports.rbegin(); it != reports.rend(); ++it) {
		addEndpoint(*it, now);
	}
	auto& ports = s.ports;
	auto add = [&](int port) {
		if (usablePort(port) && std::find(ports.begin(), ports.end(), port) == ports.end()) {
			ports.push_back(port);
		}
	};
	if (s.remote.mode == Stable) {
		s.pool = s.local.mode != Stable && _extraSockets &&
			std::count_if(_connections.begin(), _connections.end(), [](const Connection& c) { return c.route.socket < -1; }) < RetainedLimit;
		add(s.remote.port);
		return;
	}
	if (s.local.mode == Sequential && s.remote.mode == Sequential) {
		// With different strides the two sequences can meet despite skipped allocations.
		const int step = s.remote.step * (_node.identity().address() < s.peer ? 1 : 2);
		for (int i = 0; i < 32; ++i) {
			add(s.remote.port + i * step);
		}
		return;
	}
	if (s.remote.mode == Sequential) {
		for (int i = 0; i < 32; ++i) {
			add(s.remote.port + i * s.remote.step);
		}
		// A stable peer may already have a mapping from the original rendezvous.
		for (int i = 1; i <= 8; ++i) {
			add(s.remote.port - i * s.remote.step);
		}
	}
	if (s.remote.mode == Clustered) {
		for (int i = 0; i <= 128; ++i) {
			add(s.remote.port + i);
			add(s.remote.port - i);
		}
	}
	add(s.endpoints.front().address.port());
	if (s.local.mode == Unknown && s.remote.mode == Unknown) {
		return;
	}
	std::mt19937 rng(static_cast<uint32_t>(s.localNonce));
	std::uniform_int_distribution<int> randomPort(1024, 65535);
	while (ports.size() < Guesses) {
		add(randomPort(rng));
	}
}

void NatTraversal::probe(void* tPtr, const Peer& peer, int64_t now)
{
	auto& s = _session;
	if (s.chosen.socket) {
		if (now >= s.nextChallenge) {
			request(tPtr, peer, Confirm, s.chosen);
			s.nextChallenge = now + 240;
		}
		return;
	}
	// Let the other side open its mappings before the stable socket tries random ports.
	const int64_t delay = s.local.mode == Stable && s.remote.mode != Stable ? 1600 : 0;
	const unsigned int addresses = (unsigned int)s.endpoints.size();
	const unsigned int count = s.pool ? PoolSize + 1 : std::min(Guesses, (unsigned int)s.ports.size() * addresses);
	constexpr int64_t roundStart[] = {0, 500, 1500};
	const unsigned int rounds = count == Guesses ? 1 : 3;
	if (s.index >= count * rounds || now - s.probing < delay + roundStart[s.index / count]) {
		return;
	}
	for (unsigned int n = 0; n < Batch && s.burst < Batch && s.sent < PacketLimit - 16; ++n) {
		const unsigned int index = s.index % count;
		// Rotate socket assignments on each pass through the pool.
		const unsigned int address = (s.pool ? index + s.index / count : index) % addresses;
		++s.index;
		auto& endpoint = s.endpoints[address];
		Route target{s.relay.socket, endpoint.address};
		if (s.pool && index) {
			if (index > s.sockets.size()) {
				const auto socket = _transport->openSocket(s.relay.socket);
				if (socket >= -1) {
					s.index = count * rounds;
					break;
				}
				s.sockets.push_back(socket);
			}
			target.socket = s.sockets[index - 1];
		}
		// Swap the first guess with this address's reported port to avoid duplicates.
		const auto portIndex = endpoint.nextPort++ % s.ports.size();
		int port = s.ports[portIndex];
		if (s.remote.mode == Unknown || s.remote.mode == Random) {
			if (!portIndex) {
				port = endpoint.address.port();
			}
			else if (port == (int)endpoint.address.port()) {
				port = s.ports.front();
			}
		}
		target.address.setPort(port);
		request(tPtr, peer, Probe, target);
		if (s.index % count == 0) {
			break;
		}
	}
}

bool NatTraversal::tick(void* tPtr, int64_t now)
{
	for (auto i = _connections.begin(); i != _connections.end();) {
		const auto peer = _node.RR->topology->getPeerNoCache(i->peer);
		if (peer && eligible(*peer, i->network) && peer->hasLivePath(now, i->route.socket, i->route.address)) {
			++i;
		}
		else {
			release(*i);
			Mutex::Lock lock(_connectionsLock);
			i = _connections.erase(i);
		}
	}

	auto& s = _session;
	for (auto i = _candidates.begin(); i != _candidates.end();) {
		const auto& c = i->second;
		if (s.peer != i->first && now >= c.retry && !recent(now, std::max(c.introduced, c.lastFrame), HintLife)) {
			i = _candidates.erase(i);
			continue;
		}
		if (!active() && recent(now, c.lastFrame, HintLife) && now - c.firstFrame >= 1000 && now >= c.retry && c.relay) {
			const auto peer = _node.RR->topology->getPeerNoCache(i->first);
			if (peer && canStart(*peer, c, now)) {
				start(i->first, c, now);
			}
		}
		++i;
	}
	if (!active()) {
		return false;
	}
	const auto peer = _node.RR->topology->getPeerNoCache(s.peer);
	const bool live = peer && s.hasOtherPath(*peer, now);
	if (!peer || !eligible(*peer, s.network) || !recent(now, s.start, Duration) ||
		_node.RR->topology->role(_candidates.at(s.peer).root) == ZT_PEER_ROLE_LEAF ||
		(live && !s.confirmed) || (s.confirmed && !recent(now, s.confirmed, 750))) {
		finish(now, !s.confirmed && !live);
		return false;
	}
	if (now < s.nextTick) {
		return true;
	}
	s.nextTick = now + ZT_CORE_TIMER_TASK_GRANULARITY;
	s.burst = 0;
	if (s.verified) {
		// Keep the relay until both sides have verified the selected path.
		if (now >= s.nextControl) {
			request(tPtr, *peer, Commit, s.relay);
			s.nextControl = now + 500;
		}
		if (!s.confirmed && s.remoteVerified) {
			activate(tPtr, *peer);
		}
		return true;
	}
	if (!s.remoteNonce && now >= s.nextCredentials) {
		// One-way traffic may have sent a membership certificate in only one direction.
		const auto network = _node.network(s.network);
		CertificateOfMembership com;
		if (network && network->authorizedMember(peer->identity(), &com) && com) {
			Packet credentials(s.peer, _node.identity().address(), Packet::VERB_NETWORK_CREDENTIALS);
			com.serialize(credentials);
			credentials.append((uint8_t)0, 9);
			credentials.armor(peer->key(), true, false, peer->aesKeysIfSupported(), peer->identity());
			send(tPtr, s.relay, credentials.data(), credentials.size());
		}
		s.nextCredentials = now + 1200;
	}
	if (s.agreed && s.agreedSent && !s.classified) {
		discover(tPtr, now);
	}
	if (s.classified && sharedAddress(s.endpoints.front().address, now)) {
		finish(now, true);
		return false;
	}
	if (now >= s.nextControl && (!s.probing || now - s.probing < 3000)) {
		s.nextControl = now + 600;
		if (!s.remoteNonce) {
			request(tPtr, *peer, Offer, s.relay);
		}
		else {
			if (!s.remoteReady && request(tPtr, *peer, Agree, s.relay) && !s.agreedSent) {
				s.agreedSent = true;
				requestIntroductions(tPtr, *peer, now);
			}
			if (s.classified && s.readyToSend != NoReady) {
				s.readySent = request(tPtr, *peer, s.readyToSend, s.relay) || s.readySent;
			}
		}
	}
	if (s.remoteReady && s.readySent && !s.probing) {
		schedule(now);
	}
	if (s.probing && now >= s.probing) {
		probe(tPtr, *peer, now);
	}
	return true;
}

} // namespace ZeroTier
