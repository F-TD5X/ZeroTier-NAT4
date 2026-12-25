/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

#ifndef ZT_NATTRAVERSAL_HPP
#define ZT_NATTRAVERSAL_HPP

#include "Address.hpp"
#include "Path.hpp"

#include <array>
#include <map>
#include <vector>

namespace ZeroTier {

class Node;
class Peer;

// The desktop service owns the sockets. The node owns the authenticated exchange.
class NatTraversal {
  public:
	struct Transport {
		virtual int64_t openSocket(int64_t base) = 0;
		virtual void closeSocket(int64_t socket) = 0;
		virtual bool sendUdp(int64_t socket, const InetAddress& to, const void* data, unsigned int size) = 0;
		virtual bool stunServers(std::vector<InetAddress>& servers) = 0;
	};

	static constexpr unsigned int PoolSize = 128;
	static constexpr unsigned int RetainedLimit = 32;
	static constexpr unsigned int PacketLimit = 512;
	static constexpr unsigned int Guesses = 384;
	static constexpr int64_t Duration = 15000;

	explicit NatTraversal(Node& node) : _node(node) {}
	void configure(Transport* transport, bool extraSockets);
	void reset();
	bool enabled() const { return _transport != nullptr; }
	bool active() const { return _session.network != 0; }
	bool tick(void* tPtr, int64_t now);
	void observeRoot(const Path& path, const InetAddress& publicAddress, int64_t sent);
	void introduce(const Address& peer, const Address& root, const SharedPtr<Path>& path, const InetAddress& endpoint);
	void relayed(const Address& peer, uint64_t network);
	bool stunReply(int64_t socket, const InetAddress& from, const void* data, unsigned int len, int64_t now);
	bool allowDatagram(int64_t socket, const InetAddress& from, const void* data, unsigned int len) const;
	bool allowTemporary(void* tPtr, const Packet& packet, Peer& peer, const Path& path);
	bool pinned(int64_t socket, const InetAddress& remote) const;
	bool handleEcho(void* tPtr, const Packet& packet, const SharedPtr<Peer>& peer, const SharedPtr<Path>& path);

  private:
	enum Kind : uint8_t { NoReady = 0, Offer = 1, Agree, Ready, Probe, Confirm, Commit, TimedReady, Start };
	enum Mode : uint8_t { Unknown, Stable, Sequential, Clustered, Random };
	struct Mapping {
		Mode mode = Unknown;
		int port = 0;
		int step = 0;
	};
	struct Observation {
		int64_t socket, time;
		InetAddress destination, external;
	};
	struct Introduction {
		Address root;
		InetAddress endpoint;
		int64_t time;
	};
	struct Candidate {
		Address root;
		SharedPtr<Path> relay;
		InetAddress endpoint;
		std::vector<Introduction> reports;
		int64_t introduced = 0, firstFrame = 0, lastFrame = 0, retry = 0;
		uint64_t network = 0, previousNonce = 0;
		unsigned int failures = 0;
	};
	struct Route {
		int64_t socket = 0;
		InetAddress address;
		bool matches(const Path& path) const { return socket == path.localSocket() && address == path.address(); }
	};
	struct Request {
		Route route;
		Kind kind;
	};
	struct Connection {
		Address peer;
		uint64_t network;
		Route route;
	};
	struct Binding {
		InetAddress server;
		std::array<uint8_t, 12> id;
		int64_t sent = 0, nextSend = 0;
		unsigned int attempts = 0;
		bool done = false;
	};
	struct Endpoint {
		InetAddress address;
		unsigned int nextPort = 0;
	};
	struct Session {
		Address peer;
		uint64_t network = 0, localNonce = 0, remoteNonce = 0;
		Route relay;
		std::vector<Endpoint> endpoints;
		int64_t start = 0, nextControl = 0, agreed = 0, probing = 0, confirmed = 0;
		int64_t nextTick = 0, nextChallenge = 0, nextCredentials = 0;
		unsigned int sent = 0, burst = 0, index = 0;
		bool resolving = true, agreedSent = false, readySent = false, classified = false, remoteReady = false;
		Kind readyToSend = NoReady;
		int64_t startDelay = 0;
		Mapping local, remote;
		std::vector<Binding> bindings;
		std::vector<int64_t> sockets;
		std::vector<int> ports;
		std::map<uint64_t, Request> outstanding;
		Route chosen;
		SharedPtr<Path> verified;
		uint64_t replyId = 0, requestId = 0;
		bool pool = false, remoteVerified = false;
		bool hasAddress(const InetAddress& address) const;
		bool hasOtherPath(const Peer& peer, int64_t now) const;
	};

	Candidate* candidate(const Address& peer);
	bool eligible(const Peer& peer, uint64_t network) const;
	bool sharedAddress(const InetAddress& endpoint, int64_t now) const;
	bool localAddress(const InetAddress& endpoint, int64_t now) const;
	void addEndpoint(const Introduction& report, int64_t now);
	bool canStart(const Peer& peer, const Candidate& c, int64_t now) const;
	void start(const Address& peer, const Candidate& c, int64_t now);
	void finish(int64_t now, bool failed);
	bool temporary(int64_t socket) const;
	bool activate(void* tPtr, Peer& peer);
	void closeUnusedSockets();
	void observe(const Observation& sample);
	Mapping estimate(int64_t now) const;
	void requestIntroductions(void* tPtr, const Peer& peer, int64_t now);
	void discover(void* tPtr, int64_t now);
	void schedule(int64_t now);
	bool send(void* tPtr, const Route& route, const void* data, unsigned int len);
	bool request(void* tPtr, const Peer& peer, Kind kind, const Route& route);
	void probe(void* tPtr, const Peer& peer, int64_t now);
	void release(const Connection& connection);

	Node& _node;
	Transport* _transport = nullptr;
	bool _extraSockets = false;
	std::map<Address, Candidate> _candidates;
	std::vector<Observation> _samples;
	Mutex _connectionsLock;
	std::vector<Connection> _connections;
	Session _session;
};

} // namespace ZeroTier
#endif
