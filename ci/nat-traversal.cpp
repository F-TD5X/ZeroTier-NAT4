/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

#include "../node/Node.hpp"
#include "../node/Peer.hpp"
#include "../node/Topology.hpp"

#include <cstdio>
#include <cstdlib>
#include <deque>
#include <memory>
#include <random>
#include <set>

using namespace ZeroTier;

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "line %d: %s\n", __LINE__, #expr); std::abort(); } } while (0)

namespace {
int64_t now = 10000000;
const InetAddress rootIP("14.1.1.1/9993");
const InetAddress servers[] = {"15.1.1.1/3478", "15.1.1.2/19302", "15.1.1.3/19302"};

class Controller : public NetworkController {
  public:
	Identity identity;
	Sender* sender = nullptr;
	bool isPublic = false;
	void init(const Identity& id, Sender* s) override
	{
		identity = id;
		sender = s;
	}
	void request(uint64_t id, const InetAddress&, uint64_t request, const Identity& member, const Dictionary<ZT_NETWORKCONFIG_METADATA_DICT_CAPACITY>&) override
	{
		auto config = std::make_unique<NetworkConfig>();
		config->networkId = id;
		config->timestamp = now;
		config->revision = 1;
		config->issuedTo = member.address();
		config->mtu = 1400;
		if (isPublic) config->type = ZT_NETWORK_TYPE_PUBLIC;
		config->rules[0].t = ZT_NETWORK_RULE_ACTION_ACCEPT;
		config->ruleCount = 1;
		config->com = CertificateOfMembership(now, 3600000, id, member);
		CHECK(config->com.sign(identity));
		sender->ncSendConfig(id, request, member.address(), *config, false);
	}
};

enum Mapping { Stable, Sequence, Cluster, Random };

// Each external port accepts replies only from the exact destination it contacted.
struct Router {
	Mapping mapping;
	int next;
	std::mt19937 rng;
	std::map<std::pair<int64_t, InetAddress>, int> mappings;
	std::map<std::pair<int, InetAddress>, int64_t> filter;
	std::set<int> allocated;

	Router(Mapping m, int first) : mapping(m), next(first), rng(first) {}

	int outgoing(int64_t socket, const InetAddress& to)
	{
		int& port = mappings[{socket, mapping == Stable ? InetAddress() : to}];
		if (!port) {
			do {
				if (mapping == Random) {
					port = 1024 + rng() % 64512;
				}
				else if (mapping == Cluster && allocated.size() < 96) {
					port = next + rng() % 96;
				}
				else {
					port = next++;
				}
			} while (!allocated.insert(port).second);
		}
		filter[{port, to}] = socket;
		return port;
	}
};

struct Station : NatTraversal::Transport {
	struct Datagram {
		int64_t socket;
		InetAddress from;
		std::vector<uint8_t> data;
	};
	std::deque<Datagram> inbox;
	std::unique_ptr<Node> node;
	const char* secret;
	InetAddress ip;
	InetAddress peerIP;
	Router router;
	Station *root = nullptr, *other = nullptr, *secondRoot = nullptr;
	int64_t deadline = 0, serial = -1;
	unsigned int frames = 0, directFrames = 0, extra = 0, probes = 0, stun = 0, peak = 0;
	bool blocked = false, dropHints = false, dropStun = false, noSockets = false, corrupt = false;
	bool filter = false, noServers = false, forcePool = false;
	bool mixedReports = false, loseFirstStun = false;
	bool loseStart = false, legacyReady = false, sentCommit = false;
	int64_t relayDelay = 0, firstStart = 0;
	std::deque<std::pair<int64_t, Packet>> delayed;
	std::vector<int64_t> probeTimes;
	std::map<InetAddress, std::pair<int64_t, std::vector<uint8_t>>> firstStun;
	std::vector<Datagram> controls;
	bool direct = false, badBinding = false, loseAgreement = false, loseCommit = false;
	unsigned gap = 0, loss = 0;
	std::set<int64_t> sockets;
	std::set<int> guesses;
	std::set<InetAddress> targets;

	Station(const char* key, const InetAddress& addr, Mapping mapping, int first) : secret(key), ip(addr), router(mapping, first)
	{
		ZT_Node_Callbacks cb{};
		cb.stateGetFunction = [](ZT_Node*, void* u, void*, ZT_StateObjectType type, const uint64_t*, void* dest, unsigned len) {
			if (type != ZT_STATE_OBJECT_IDENTITY_SECRET) return -1;
			const char* str = static_cast<Station*>(u)->secret;
			CHECK(strlen(str) < len);
			memcpy(dest, str, strlen(str));
			return (int)strlen(str);
		};
		cb.statePutFunction = [](ZT_Node*, void*, void*, ZT_StateObjectType, const uint64_t*, const void*, int) {};
		cb.eventCallback = [](ZT_Node*, void*, void*, ZT_Event, const void*) {};
		cb.virtualNetworkConfigFunction = [](ZT_Node*, void*, void*, uint64_t, void**, ZT_VirtualNetworkConfigOperation, const ZT_VirtualNetworkConfig*) { return 0; };
		cb.virtualNetworkFrameFunction = [](ZT_Node*, void* u, void*, uint64_t, void**, uint64_t, uint64_t, unsigned, unsigned, const void* data, unsigned len) {
			auto& e = *static_cast<Station*>(u);
			CHECK(len == 12 && !memcmp(data, "offline test", 12));
			++e.frames;
			if (e.direct) ++e.directFrames;
		};
		cb.pathCheckFunction = [](ZT_Node*, void* u, void*, uint64_t, int64_t, const sockaddr_storage* destination) {
			auto& e = *static_cast<Station*>(u);
			return e.filter && InetAddress(destination).ipsEqual(e.other->ip) ? 0 : 1;
		};
		cb.wirePacketSendFunction = [](ZT_Node*, void* u, void*, int64_t socket, const sockaddr_storage* addr, const void* data, unsigned len, unsigned) {
			return static_cast<Station*>(u)->wire(socket, InetAddress(addr), data, len) ? 0 : -1;
		};
		ZT_Node_Config config{};
		node.reset(new Node(this, nullptr, &config, &cb, now));
	}

	void enqueue(int64_t socket, const InetAddress& from, const void* data, unsigned len)
	{
		const auto bytes = static_cast<const uint8_t*>(data);
		inbox.push_back({socket, from, {bytes, bytes + len}});
	}

	bool wire(int64_t socket, const InetAddress& to, const void* data, unsigned len)
	{
		if (root == this) {
			for (auto leaf : {other, other->other}) {
				if (to.ipsEqual(leaf->ip) || to.ipsEqual(leaf->peerIP)) {
					const auto it = leaf->router.filter.find({to.port(), ip});
					if (it != leaf->router.filter.end()) {
						if (leaf->dropHints && len >= ZT_PROTO_MIN_PACKET_LENGTH && Packet(data, len).source() == node->identity().address()) return true;
						leaf->enqueue(it->second, ip, data, len);
					}
				}
			}
			return true;
		}
		Station* relay = to == rootIP ? root : (secondRoot && to == secondRoot->ip ? secondRoot : nullptr);
		if (!root || (!relay && !to.ipsEqual(other->peerIP ? other->peerIP : other->ip))) return true;
		if (!socket || socket == -1) socket = 1;
		CHECK(socket == 1 || sockets.count(socket));
		InetAddress from = to != rootIP && peerIP ? peerIP : ip;
		from.setPort(router.outgoing(socket, to));
		if (relay) {
			relay->enqueue(1, from, data, len);
		}
		else if (!blocked && !other->blocked && !(forcePool && socket == 1)) {
			const auto it = other->router.filter.find({to.port(), from});
			if (it != other->router.filter.end() && !(other->forcePool && it->second == 1)) {
				other->enqueue(it->second, from, data, len);
			}
		}
		return true;
	}

	bool stunServers(std::vector<InetAddress>& out) override
	{
		if (!noServers) out.assign(std::begin(servers), std::end(servers));
		return true;
	}
	int64_t openSocket(int64_t base) override
	{
		CHECK(base == 1);
		if (noSockets) return 0;
		sockets.insert(--serial);
		peak = std::max(peak, (unsigned)sockets.size());
		CHECK(peak <= NatTraversal::PoolSize);
		return serial;
	}
	void closeSocket(int64_t socket) override { CHECK(sockets.erase(socket) == 1); }

	bool sendUdp(int64_t socket, const InetAddress& to, const void* data, unsigned len) override
	{
		CHECK(++extra <= NatTraversal::PacketLimit);
		for (const auto& server : servers) {
			if (to != server) continue;
			CHECK(socket == 1 && len == 20);
			++stun;
			if (loseFirstStun) {
				const auto* bytes = static_cast<const uint8_t*>(data);
				auto& first = firstStun[to];
				if (!first.first) {
					first = {now, {bytes, bytes + len}};
					return true;
				}
				CHECK(now - first.first >= 500 && !memcmp(data, first.second.data(), len));
			}
			if (dropStun) return true;
			Buffer<32> answer(data, len);
			CHECK(answer.at<uint32_t>(0) == 0x00010000 && answer.at<uint32_t>(4) == 0x2112a442);
			answer.setAt(0, (uint32_t)0x0101000c);
			answer.append((uint32_t)0x00200008);
			answer.append((uint16_t)1);
			answer.append((uint16_t)(router.outgoing(socket, to) ^ 0x2112));
			const InetAddress external = mixedReports && to == servers[1] ? InetAddress("13.1.1.3/0") : ip;
			Buffer<4> address(external.rawIpData(), 4);
			answer.append((uint32_t)(address.at<uint32_t>(0) ^ 0x2112a442));
			if (badBinding) answer[8] ^= 1;
			if (stun == 3) router.next += gap;
			enqueue(socket, to, answer.data(), answer.size());
			return true;
		}
		Packet packet(data, len);
		CHECK(packet.isEncrypted() && packet.destination() == other->node->identity().address());
		if (secondRoot && to == secondRoot->ip) return wire(socket, to, data, len);
		if (to != rootIP) {
			CHECK((to.ipsEqual(other->ip) || to.ipsEqual(other->peerIP)) && to.port() >= 1024);
			++probes;
			probeTimes.push_back(now);
			guesses.insert(to.port());
			targets.insert(to);
			if (probes <= loss) {
				router.outgoing(socket, to);
				return true;
			}
		}
		else if (len == ZT_PACKET_IDX_PAYLOAD + 34) {
			Packet clear(packet);
			CHECK(clear.dearmor(peer()->key(), peer()->aesKeys(), other->node->identity()));
			const auto kind = clear[ZT_PACKET_IDX_PAYLOAD + 4];
			if (kind == 7 && legacyReady) {
				clear[ZT_PACKET_IDX_PAYLOAD + 4] = 3;
				clear[ZT_PACKET_IDX_PAYLOAD + 7] = 0;
				clear.newInitializationVector();
				clear.armor(peer()->key(), true, false, peer()->aesKeysIfSupported(), node->identity());
				packet = clear;
			}
			if (kind == 8) {
				if (!firstStart) firstStart = now;
				if (loseStart) {
					loseStart = false;
					return true;
				}
			}
			if (loseAgreement && kind == 2) {
				loseAgreement = false;
				return true;
			}
			if (kind == 6) {
				sentCommit = true;
				if (loseCommit) {
					loseCommit = false;
					return true;
				}
			}
		}
		if (to == rootIP && relayDelay) {
			CHECK(socket == 1);
			delayed.emplace_back(now + relayDelay, packet);
			return true;
		}
		if (to == rootIP && controls.size() < 4) {
			packet.incrementHops();
			const auto bytes = static_cast<const uint8_t*>(packet.data());
			controls.push_back({socket, rootIP, {bytes, bytes + packet.size()}});
		}
		if (corrupt) packet[ZT_PACKET_IDX_MAC] ^= 1;
		return wire(socket, to, packet.data(), packet.size());
	}

	void drain()
	{
		while (!inbox.empty()) {
			auto d = std::move(inbox.front());
			inbox.pop_front();
			if (node->nat.stunReply(d.socket, d.from, d.data.data(), d.data.size(), now)) continue;
			direct = d.from != rootIP && (!secondRoot || d.from != secondRoot->ip);
			CHECK(node->processWirePacket(nullptr, now, d.socket, &d.from, d.data.data(), d.data.size(), &deadline) == ZT_RESULT_OK);
		}
	}

	void deliver()
	{
		while (!delayed.empty() && delayed.front().first <= now) {
			const auto& packet = delayed.front().second;
			wire(1, rootIP, packet.data(), packet.size());
			delayed.pop_front();
		}
	}

	void tick()
	{
		deliver();
		CHECK(node->processBackgroundTasks(nullptr, now, &deadline) == ZT_RESULT_OK);
		if (node->nat.active()) CHECK(deadline == now + ZT_CORE_TIMER_TASK_GRANULARITY);
	}

	void frame(uint64_t nwid)
	{
		const MAC src(node->identity().address(), nwid), dest(other->node->identity().address(), nwid);
		CHECK(node->processVirtualNetworkFrame(nullptr, now, nwid, src.toInt(), dest.toInt(), 0x88b5, 0, "offline test", 12, &deadline) == ZT_RESULT_OK);
	}

	SharedPtr<Peer> peer() const { return node->RR->topology->getPeerNoCache(other->node->identity().address()); }
};

enum Case { Normal, Blocked, OneWay, MissingHint, NoStun, Stock, NoPool, BadControl, Revoked, Rebind, SharedIP, Gaps, Loss, LostAgree, Exhausted, BadBinding, Retry, Public, Cold, Stale, Filter, NoServers, LowBandwidth, Off, Disable, Replay, PoolOnly, SharedGateway, MissedFirstHint, AlternateIP, MixedReports, StunRetry, LateIP, StaleIP, SlowRelay, LostStart, Legacy, OtherPath };

void simulate(const std::array<std::string, 4>& keys, Mapping left, Mapping right, Case test, bool expectDirect,
	unsigned coordinatorRtt = 180, unsigned followerRtt = 180)
{
	Controller controller;
	controller.isPublic = test == Public;
	Station moon(keys[0].c_str(), rootIP, Stable, 9993);
	std::unique_ptr<Station> second;
	Station a(keys[1].c_str(), "12.1.1.1/0", left, 31000);
	Station b(keys[2].c_str(), test == SharedIP ? "12.1.1.1/0" : "13.1.1.1/0", right, 41000);
	moon.root = a.root = b.root = &moon;
	moon.other = b.other = &a;
	a.other = &b;
	moon.node->setNetconfMaster(&controller);
	const uint64_t nwid = (moon.node->address() << 24) | 1;
	const auto signing = ECC::generate();
	World::Root root;
	root.identity = Identity(moon.node->RR->publicIdentityStr);
	root.stableEndpoints.push_back(rootIP);
	const auto world = World::make(World::TYPE_MOON, 42, now, signing.pub, {root}, signing);
	for (auto e : {&moon, &a, &b}) CHECK(e->node->RR->topology->addWorld(nullptr, world, true));
	CHECK(moon.node->RR->topology->amUpstream());
	auto flush = [&] {
		for (unsigned i = 0; !moon.other->inbox.empty() || !b.inbox.empty() || !moon.inbox.empty() || (second && !second->inbox.empty()); ++i) {
			CHECK(i < 100);
			moon.drain();
			if (second) second->drain();
			moon.other->drain();
			b.drain();
		}
	};
	auto join = [&](Station* e) {
		if (test == SharedIP) now += ZT_IDENTITY_VALIDATION_SOURCE_RATE_LIMIT;
		e->node->nat.configure((e == &a && test == Stock) || test == Off ? nullptr : e, test != NoPool);
		e->node->RR->topology->getPeerNoCache(root.identity.address())->sendHELLO(nullptr, 1, rootIP, now);
		flush();
		CHECK(e->node->join(nwid, nullptr, nullptr) == ZT_RESULT_OK);
		e->tick();
		flush();
		CHECK(e->node->online() && e->node->network(nwid)->status() == ZT_NETWORK_STATUS_OK);
		if (test == Cold) return;
		const auto id = Identity(e->other->node->RR->publicIdentityStr);
		e->node->RR->topology->addPeer(nullptr, SharedPtr<Peer>(new Peer(e->node->RR, e->node->identity(), id)));
	};
	join(&a);
	join(&b);
	if (test == SharedGateway || test == MissedFirstHint) {
		// Fail once, then retry with a different peer behind the same NAT or a fresh introduction.
		Station sibling(keys[3].c_str(), a.ip, left, 32000);
		if (test == SharedGateway) {
			now += ZT_IDENTITY_VALIDATION_SOURCE_RATE_LIMIT;
			sibling.root = &moon;
			sibling.other = &b;
			moon.other = b.other = &sibling;
			CHECK(sibling.node->RR->topology->addWorld(nullptr, world, true));
			join(&sibling);
			const auto id = Identity(sibling.node->RR->publicIdentityStr);
			b.node->RR->topology->addPeer(nullptr, SharedPtr<Peer>(new Peer(b.node->RR, b.node->identity(), id)));
			sibling.blocked = true;
		}
		else {
			a.dropHints = true;
		}
		now += 2000;
		moon.other->frame(nwid);
		flush();
		for (int elapsed = 0; elapsed < NatTraversal::Duration + 3000; elapsed += 60, now += 60) {
			moon.other->tick();
			b.tick();
			flush();
		}
		CHECK(b.extra && !b.node->nat.active() && !b.peer()->hasLivePath(now));
		CHECK(test == SharedGateway ? b.probes > 0 : !a.extra);
		moon.other = b.other = &a;
		b.extra = 0;
		a.frames = b.frames = 0;
		if (test == MissedFirstHint) now += ZT_MIN_UNITE_INTERVAL;
	}
	a.blocked = test == Blocked || test == Revoked || test == Rebind || test == NoStun || test == BadBinding || test == Exhausted || test == Retry;
	if (test == Gaps) {
		a.gap = 7;
		b.gap = 10;
	}
	if (test == Loss) a.loss = b.loss = 32;
	if (test == LostAgree) a.loseAgreement = true;
	if (test == BadBinding) a.badBinding = b.badBinding = true;
	if (test == Exhausted) b.noSockets = true;
	a.dropHints = b.dropHints = test == MissingHint;
	a.dropStun = b.dropStun = test == NoStun;
	if (test == AlternateIP || test == LateIP || test == StaleIP) b.peerIP = InetAddress("13.1.1.2/41000");
	if (test == StaleIP) {
		a.node->nat.introduce(b.node->identity().address(), root.identity.address(), a.node->RR->topology->getPath(1, rootIP), b.peerIP);
		now += ZT_MIN_UNITE_INTERVAL;
	}
	if (test == LateIP && !expectDirect) a.blocked = true;
	if (test == MixedReports) {
		a.blocked = a.dropStun = b.mixedReports = true;
	}
	if (test == StunRetry) a.loseFirstStun = b.loseFirstStun = true;
	a.corrupt = test == BadControl;
	a.noServers = b.noServers = test == NoServers;
	if (test == NoServers || test == Disable || test == Replay) a.blocked = true;
	if (test == LowBandwidth) a.node->setLowBandwidthMode(true);
	if (test == PoolOnly) a.loseCommit = b.forcePool = true;
	now += 2000;
	const auto previousHints = b.node->_stats.inVerbCounts[Packet::VERB_RENDEZVOUS];
	a.frame(nwid);
	if (test != OneWay && test != Cold) b.frame(nwid);
	flush();
	CHECK(b.frames == 1 && a.frames == (test == OneWay || test == Cold ? 0u : 1u));
	CHECK(b.node->_stats.inVerbCounts[Packet::VERB_RENDEZVOUS] == previousHints + (test == MissingHint ? 0u : 1u));
	if (test == AlternateIP) {
		second = std::make_unique<Station>(keys[3].c_str(), "14.1.1.2/9993", Stable, 9993);
		second->root = a.secondRoot = b.secondRoot = second.get();
		second->other = &a;
		World::Root alternate;
		alternate.identity = Identity(second->node->RR->publicIdentityStr);
		alternate.stableEndpoints.push_back(second->ip);
		const auto world2 = World::make(World::TYPE_MOON, 43, now, signing.pub, {alternate}, signing);
		CHECK(second->node->RR->topology->addWorld(nullptr, world2, true));
		for (auto e : {&a, &b}) {
			CHECK(e->node->RR->topology->addWorld(nullptr, world2, true));
			e->node->RR->topology->getPeerNoCache(alternate.identity.address())->sendHELLO(nullptr, 1, second->ip, now);
			flush();
		}
	}
	Station& coordinator = a.node->address() < b.node->address() ? a : b;
	if (test == SlowRelay || test == LostStart) {
		printf("Relay RTT %u/%u ms, lost first Start: %d\n", coordinatorRtt, followerRtt, test == LostStart);
		coordinator.loseStart = test == LostStart;
		for (auto e : {&a, &b}) {
			e->relayDelay = (coordinatorRtt + followerRtt) / 2;
			auto path = e->node->RR->topology->getPath(1, rootIP);
			const unsigned int rtt = e == &coordinator ? coordinatorRtt : followerRtt;
			path->updateLatency(path->latency() == 0xffff ? rtt : 2 * rtt - path->latency(), now);
			CHECK(path->latency() == rtt);
		}
	}
	if (test == Legacy) coordinator.other->legacyReady = true;
	if (test == OtherPath) a.relayDelay = b.relayDelay = 180;
	if (test == Stale) now += 30000;
	if (test == Filter) a.filter = true;
	const int tick = ZT_CORE_TIMER_TASK_GRANULARITY;
	const int step = a.relayDelay % tick ? 5 : tick;
	for (int elapsed = 0; elapsed < NatTraversal::Duration + 3000; elapsed += step, now += step) {
		if (elapsed % tick) {
			a.deliver();
			b.deliver();
			flush();
			continue;
		}
		if (test == LateIP && elapsed == (expectDirect ? 2400 : 4200)) {
			CHECK(b.probes && a.node->nat.active());
			if (!expectDirect) CHECK(a.probes > 0);
			a.node->nat.introduce(b.node->identity().address(), root.identity.address(), a.node->RR->topology->getPath(1, rootIP), b.peerIP);
		}
		if (elapsed == 2400 && test == Disable) {
			CHECK(!b.sockets.empty());
			b.node->nat.configure(nullptr, false);
		}
		if (elapsed == 2400 && test == Revoked) b.node->network(nwid)->setAccessDenied(nullptr);
		if (elapsed == 2400 && test == Rebind) b.node->nat.reset();
		a.tick();
		b.tick();
		flush();
		if (test == OtherPath && (a.sentCommit || b.sentCommit)) {
			Station& e = a.sentCommit ? a : b;
			CHECK(e.node->nat.active() && !e.peer()->hasLivePath(now));
			const auto path = e.node->RR->topology->getPath(1, InetAddress("13.1.1.2/9993"));
			path->received(now);
			e.peer()->received(nullptr, path, 0, 1, 0, Packet::VERB_OK, 2, Packet::VERB_ECHO, false, nwid, ZT_QOS_NO_FLOW);
			now += ZT_CORE_TIMER_TASK_GRANULARITY;
			e.tick();
			CHECK(!e.node->nat.active());
			CHECK(e.peer()->getAppropriatePath(now, false) == path);
			return;
		}
		if (elapsed < 1000) CHECK(!a.extra && !b.extra);
		if (test == PoolOnly) {
			const auto receiveA = a.frames, receiveB = b.frames;
			a.frame(nwid);
			b.frame(nwid);
			flush();
			CHECK(a.frames == receiveA + 1 && b.frames == receiveB + 1);
		}
	}
	CHECK(test != OtherPath);
	const bool direct = a.peer()->hasLivePath(now) && b.peer()->hasLivePath(now);
	printf("NAT %d/%d case %d direct %d, packets %u/%u, STUN %u/%u, sockets %u/%u\n", left, right, test, direct, a.extra, b.extra, a.stun, b.stun, a.peak, b.peak);
	if (direct != expectDirect) fprintf(stderr, "live %d/%d retained %zu/%zu\n", a.peer()->hasLivePath(now), b.peer()->hasLivePath(now), a.sockets.size(), b.sockets.size());
	CHECK(direct == expectDirect);
	CHECK(!a.node->nat.active() && !b.node->nat.active());
	if (test == NoServers) {
		for (auto e : {&a, &b}) {
			const auto& times = e->probeTimes;
			CHECK(times.size() == 3);
			CHECK(times[1] - times[0] >= 500 && times[1] - times[0] < 500 + ZT_CORE_TIMER_TASK_GRANULARITY);
			CHECK(times[2] - times[0] >= 1500 && times[2] - times[0] < 1500 + ZT_CORE_TIMER_TASK_GRANULARITY);
		}
	}
	if (test == SlowRelay || test == LostStart) {
		CHECK(coordinator.firstStart && !coordinator.other->firstStart && !coordinator.loseStart);
		for (auto e : {&a, &b}) {
			const auto path = e->peer()->getAppropriatePath(now, false);
			CHECK(path && e->node->nat.pinned(path->localSocket(), path->address()));
		}
		CHECK(!a.probeTimes.empty() && !b.probeTimes.empty());
		const auto delay = coordinator.relayDelay;
		const auto sent = coordinator.firstStart + (test == LostStart ? 600 : 0);
		CHECK(coordinator.probeTimes.front() - coordinator.firstStart == (delay + tick - 1) / tick * tick);
		CHECK(coordinator.other->probeTimes.front() - sent == (delay / tick + 1) * tick);
	}
	if (test == Legacy) CHECK(!a.firstStart && !b.firstStart);
	if (test == StunRetry) CHECK(a.stun == 6 && b.stun == 6);
	if (test == NoStun) CHECK(a.stun == 9 && b.stun == 9);
	if (test == MixedReports) CHECK(a.guesses.size() == NatTraversal::Guesses && !a.peak);
	if (test == AlternateIP || (test == LateIP && direct)) CHECK(a.peer()->getAppropriatePath(now, false)->address().ipsEqual(b.peerIP));
	if (test == LateIP && !direct) CHECK(a.probes == NatTraversal::Guesses && a.targets.size() == a.probes && a.targets.count(b.peerIP));
	if (test == StaleIP) CHECK(a.guesses.size() == NatTraversal::Guesses && !a.targets.count(b.peerIP) && b.peak == NatTraversal::PoolSize);
	if (test == Replay) {
		const auto packets = a.extra + b.extra;
		CHECK(!a.controls.empty());
		for (const auto& packet : a.controls) b.inbox.push_back(packet);
		flush();
		a.tick();
		b.tick();
		CHECK(a.extra + b.extra == packets && !b.node->nat.active());
	}
	if (test == PoolOnly) CHECK(!a.loseCommit && b.peak == 128 && b.sockets.size() == 1 && b.peer()->getAppropriatePath(now, false)->localSocket() < -1);
	if (test == Stock || test == LowBandwidth || test == MissingHint || test == BadControl || test == SharedIP) CHECK(!a.stun && !b.stun);
	if (test == Off || test == MissingHint || test == SharedIP || test == Public || test == Stale) CHECK(!a.extra && !b.extra);
	if (test == Filter) CHECK(!a.probes);
	if (test == NoServers) CHECK(!a.stun && !b.stun);
	if (test == NoStun || test == BadBinding || test == NoServers) CHECK(a.guesses.size() <= 1 && b.guesses.size() <= 1);
	if (test == NoPool || test == Exhausted) CHECK(!a.peak && !b.peak);
	if (test == Blocked && right == Random) {
		CHECK(a.guesses.size() == NatTraversal::Guesses);
		if (left == Stable) CHECK(b.peak == NatTraversal::PoolSize);
		else CHECK(b.guesses.size() == NatTraversal::Guesses);
	}
	if (test == Revoked || test == Rebind) CHECK(b.sockets.empty());
	if (test == LostAgree) CHECK(!a.loseAgreement);
	if (test == Retry) {
		a.extra = b.extra = 0;
		unsigned attempts = 1;
		int64_t ended = now - 2000;
		const int delays[] = {0, 5, 10, 20, 30, 30, 30};
		const auto peerA = moon.node->RR->topology->getPeerNoCache(a.node->identity().address());
		const auto peerB = moon.node->RR->topology->getPeerNoCache(b.node->identity().address());
		bool running = false;
		for (int t = 0; attempts < 7 && t < 200000; t += 60, now += 60) {
			if (t % 6000 == 0) {
				a.frame(nwid);
				b.frame(nwid);
				// Supply fresh introductions so the moon's 30-second interval does not mask the retry timer.
				if (!running) peerA->introduce(nullptr, now, peerB);
				flush();
			}
			a.tick();
			b.tick();
			flush();
			if (running && !a.node->nat.active()) {
				running = false;
				ended = now;
				a.extra = b.extra = 0;
			}
			if (!running && a.node->nat.active()) {
				CHECK(now - ended >= delays[attempts] * 1000 - 200);
				CHECK(now - ended < delays[attempts] * 1000 + 200);
				++attempts;
				running = true;
			}
		}
		CHECK(attempts == 7);
		a.node->nat.reset();
		b.node->nat.reset();
	}
	if (direct) {
		CHECK(a.sockets.size() <= 1 && b.sockets.size() <= 1);
		a.frame(nwid);
		b.frame(nwid);
		flush();
		CHECK(a.directFrames && b.directFrames);
		if (left == Stable && right == Stable) {
			CHECK(!a.extra && !b.extra);
			return;
		}
		now += 15000;
		a.peer()->doPingAndKeepalive(nullptr, now);
		b.peer()->doPingAndKeepalive(nullptr, now);
		flush();
		CHECK(a.peer()->hasLivePath(now) && b.peer()->hasLivePath(now));
		a.blocked = true;
		now += 20000;
		a.tick();
		b.tick();
		flush();
		CHECK(!a.peer()->hasLivePath(now) && !b.peer()->hasLivePath(now));
	}
	CHECK(a.sockets.empty() && b.sockets.empty());
	if (test != Revoked) {
		const unsigned frames = b.frames;
		a.frame(nwid);
		flush();
		CHECK(b.frames == frames + 1);
	}
}
void birthdayModel()
{
	std::mt19937 rng(20261217);
	std::uniform_int_distribution<unsigned> port(1024, 65535);
	std::vector<int> mappings(65536), guesses(65536);
	int hits = 0;
	for (int trial = 1; trial <= 10000; ++trial) {
		for (unsigned i = 0; i < NatTraversal::PoolSize;) {
			const auto p = port(rng);
			if (mappings[p] != trial) {
				mappings[p] = trial;
				++i;
			}
		}
		for (unsigned i = 0; i < NatTraversal::Guesses;) {
			const auto p = port(rng);
			if (guesses[p] == trial) continue;
			guesses[p] = trial;
			++i;
			if (mappings[p] == trial) {
				++hits;
				break;
			}
		}
	}
	printf("Birthday model: %d matches / 10000 trials\n", hits);
	CHECK(hits >= 5000);
}
} // namespace

int main()
{
	setbuf(stdout, nullptr);
	birthdayModel();
	std::array<std::string, 4> keys;
	for (auto& key : keys) {
		Identity id;
		id.generate();
		char str[ZT_IDENTITY_STRING_BUFFER_LENGTH];
		key = id.toString(true, str);
	}
	simulate(keys, Sequence, Sequence, Normal, true);
	for (unsigned rtt : {180, 200, 225, 250}) {
		for (auto scenario : {SlowRelay, LostStart}) simulate(keys, Sequence, Sequence, scenario, true, rtt, rtt);
	}
	simulate(keys, Sequence, Sequence, LostStart, true, 120, 240);
	for (auto scenario : {Legacy, OtherPath}) simulate(keys, Sequence, Sequence, scenario, true);
	simulate(keys, Sequence, Sequence, OneWay, true);
	simulate(keys, Sequence, Sequence, NoPool, true);
	simulate(keys, Stable, Stable, Normal, true);
	simulate(keys, Stable, Sequence, Normal, true);
	simulate(keys, Stable, Sequence, NoPool, true);
	simulate(keys, Stable, Cluster, Normal, true);
	simulate(keys, Cluster, Stable, Normal, true);
	for (auto scenario : {Blocked, MissingHint, NoStun, BadControl, Stock, Revoked, Rebind, SharedIP}) {
		simulate(keys, Sequence, Sequence, scenario, false);
	}
	simulate(keys, Random, Random, Blocked, false);
	simulate(keys, Stable, Random, Exhausted, false);
	simulate(keys, Sequence, Sequence, Gaps, true);
	simulate(keys, Sequence, Sequence, Loss, true);
	simulate(keys, Sequence, Sequence, LostAgree, true);
	simulate(keys, Sequence, Sequence, BadBinding, false);
	simulate(keys, Sequence, Sequence, Retry, false);
	for (auto scenario : {Public, Stale, Filter, NoServers}) simulate(keys, Sequence, Sequence, scenario, false);
	simulate(keys, Sequence, Sequence, Cold, true);
	for (auto scenario : {Off, LowBandwidth, Replay}) simulate(keys, Sequence, Sequence, scenario, false);
	simulate(keys, Stable, Cluster, Disable, false);
	simulate(keys, Stable, Cluster, PoolOnly, true);
	simulate(keys, Stable, Random, Blocked, false);
	simulate(keys, Sequence, Random, Blocked, false);
	simulate(keys, Stable, Cluster, SharedGateway, true);
	simulate(keys, Stable, Cluster, MissedFirstHint, true);
	simulate(keys, Stable, Cluster, AlternateIP, true);
	simulate(keys, Cluster, Stable, AlternateIP, true);
	simulate(keys, Sequence, Stable, MixedReports, false);
	simulate(keys, Stable, Cluster, StunRetry, true);
	simulate(keys, Stable, Cluster, LateIP, true);
	simulate(keys, Stable, Random, LateIP, false);
	simulate(keys, Stable, Cluster, StaleIP, false);
}
