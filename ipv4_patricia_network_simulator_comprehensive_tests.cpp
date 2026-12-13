#include <array>
#include <queue>
#include <limits>
#include <functional>
#include <cstdint>
#include <iostream>
#include <memory>
#include <random>
#include <string>
#include <stdexcept>
#include <utility>
#include <vector>

using namespace std;

struct RouteEntry {
    uint32_t network = 0;
    int prefixLength = 0;
    int nextHop = -1;
    long long cost = 0;
    bool isConnected = false;
};

// IPv4 longest-prefix-match table implemented as a path-compressed binary
// prefix trie (radix trie / Patricia-style trie). Each edge stores a bit string.
// Prefix routes may terminate at any node, including the root for /0.
class PatriciaLPM {
public:
    struct Match {
        bool found = false;
        uint32_t network = 0;
        uint32_t mask = 0;
        int prefixLength = -1;
        string route; // Kept for the original Patricia self-tests.
        RouteEntry entry{};
        bool hasEntry = false;
    };

    enum class InsertResult {
        Inserted,
        DuplicatePrefix,
        InvalidMask,
        InvalidNetwork
    };

private:
    struct Node {
        string label; // compressed bits on edge from parent; root label is empty
        array<unique_ptr<Node>, 2> child{};
        bool hasRoute = false;
        uint32_t network = 0;
        uint32_t mask = 0;
        int prefixLength = -1;
        string route; // Human-readable route for legacy trie use.
        RouteEntry entry{};
        bool hasEntry = false;

        explicit Node(string edgeBits = "") : label(std::move(edgeBits)) {}
    };

    unique_ptr<Node> root = make_unique<Node>();

    static bool validMask(uint32_t mask) {
        bool zeroSeen = false;
        for (int bit = 31; bit >= 0; --bit) {
            const bool one = ((mask >> bit) & 1U) != 0;
            if (!one) zeroSeen = true;
            else if (zeroSeen) return false;
        }
        return true;
    }

    static int getPrefixLength(uint32_t mask) {
        int length = 0;
        for (int bit = 31; bit >= 0; --bit) {
            if ((mask >> bit) & 1U) ++length;
            else break;
        }
        return length;
    }

    static uint32_t maskForPrefix(int prefix) {
        if (prefix == 0) return 0U;
        return 0xFFFFFFFFU << (32 - prefix);
    }

    static string bitsOf(uint32_t ip, int count) {
        string bits;
        bits.reserve(static_cast<size_t>(count));
        for (int bit = 31; bit >= 32 - count; --bit)
            bits.push_back(((ip >> bit) & 1U) ? '1' : '0');
        return bits;
    }

    static int commonPrefixLength(const string& a, const string& b) {
        size_t i = 0;
        while (i < a.size() && i < b.size() && a[i] == b[i]) ++i;
        return static_cast<int>(i);
    }

    static string ipToString(uint32_t ip) {
        return to_string((ip >> 24) & 255U) + "." +
               to_string((ip >> 16) & 255U) + "." +
               to_string((ip >> 8) & 255U) + "." +
               to_string(ip & 255U);
    }

    static void printNode(const Node* node, int depth) {
        if (!node) return;
        cout << string(static_cast<size_t>(depth * 2), ' ')
             << "edge=\"" << node->label << "\"";
        if (node->hasRoute) {
            cout << " route=\"" << node->route << "\""
                 << " network=" << ipToString(node->network)
                 << " /" << node->prefixLength;
        }
        cout << '\n';
        for (int bit = 0; bit <= 1; ++bit)
            if (node->child[bit]) printNode(node->child[bit].get(), depth + 1);
    }

public:
    // Duplicate policy: first route for a given network/prefix wins.
    InsertResult insertImpl(uint32_t network, uint32_t mask,
                            const string& route,
                            const RouteEntry* structuredEntry) {
        if (!validMask(mask)) return InsertResult::InvalidMask;
        if ((network & mask) != network) return InsertResult::InvalidNetwork;

        const int prefix = getPrefixLength(mask);
        const string key = bitsOf(network, prefix);
        Node* current = root.get();
        size_t pos = 0;

        // /0 has an empty key and is stored directly at the root.
        while (pos < key.size()) {
            const int branch = key[pos] - '0';

            if (!current->child[branch]) {
                auto added = make_unique<Node>(key.substr(pos));
                added->hasRoute = true;
                added->network = network;
                added->mask = mask;
                added->prefixLength = prefix;
                added->route = route;
                if (structuredEntry) {
                    added->entry = *structuredEntry;
                    added->hasEntry = true;
                }
                current->child[branch] = std::move(added);
                return InsertResult::Inserted;
            }

            Node* next = current->child[branch].get();
            const string remaining = key.substr(pos);
            const int common = commonPrefixLength(next->label, remaining);

            // Entire existing edge matches: descend, or arrive at its endpoint.
            if (common == static_cast<int>(next->label.size())) {
                pos += static_cast<size_t>(common);
                current = next;
                continue;
            }

            // Split the existing edge at the first mismatch or at the new
            // prefix endpoint when the new key ends inside the old edge.
            auto split = make_unique<Node>(next->label.substr(0, static_cast<size_t>(common)));
            string oldSuffix = next->label.substr(static_cast<size_t>(common));
            next->label = oldSuffix;
            const int oldBranch = oldSuffix[0] - '0';
            split->child[oldBranch] = std::move(current->child[branch]);
            current->child[branch] = std::move(split);

            Node* splitNode = current->child[branch].get();
            pos += static_cast<size_t>(common);

            if (pos == key.size()) {
                // New prefix terminates at the split node.
                splitNode->hasRoute = true;
                splitNode->network = network;
                splitNode->mask = mask;
                splitNode->prefixLength = prefix;
                splitNode->route = route;
                if (structuredEntry) {
                    splitNode->entry = *structuredEntry;
                    splitNode->hasEntry = true;
                }
            } else {
                // New and old keys diverge after the common portion.
                string newSuffix = key.substr(pos);
                const int newBranch = newSuffix[0] - '0';
                auto added = make_unique<Node>(std::move(newSuffix));
                added->hasRoute = true;
                added->network = network;
                added->mask = mask;
                added->prefixLength = prefix;
                added->route = route;
                if (structuredEntry) {
                    added->entry = *structuredEntry;
                    added->hasEntry = true;
                }
                splitNode->child[newBranch] = std::move(added);
            }
            return InsertResult::Inserted;
        }

        // The route prefix ends at the current node (including /0 at root).
        if (current->hasRoute) return InsertResult::DuplicatePrefix;
        current->hasRoute = true;
        current->network = network;
        current->mask = mask;
        current->prefixLength = prefix;
        current->route = route;
        if (structuredEntry) {
            current->entry = *structuredEntry;
            current->hasEntry = true;
        }
        return InsertResult::Inserted;
    }

    InsertResult insert(uint32_t network, uint32_t mask, const string& route) {
        return insertImpl(network, mask, route, nullptr);
    }

    InsertResult insert(uint32_t network, uint32_t mask,
                        const RouteEntry& entry) {
        if (entry.network != network ||
            entry.prefixLength != getPrefixLength(mask)) {
            return InsertResult::InvalidNetwork;
        }
        return insertImpl(network, mask, "forwarding route", &entry);
    }

    void clear() {
        root = make_unique<Node>();
    }

    Match lookup(uint32_t destination) const {
        const Node* current = root.get();
        Match best;
        if (current->hasRoute) {
            best = {true, current->network, current->mask,
                    current->prefixLength, current->route};
            best.entry = current->entry;
            best.hasEntry = current->hasEntry;
        }

        const string bits = bitsOf(destination, 32);
        size_t pos = 0;
        while (pos < bits.size()) {
            const int branch = bits[pos] - '0';
            const Node* next = current->child[branch].get();
            if (!next) break;

            const string& label = next->label;
            if (pos + label.size() > bits.size() ||
                bits.compare(pos, label.size(), label) != 0) {
                break;
            }

            pos += label.size();
            current = next;
            if (current->hasRoute) {
                best = {true, current->network, current->mask,
                        current->prefixLength, current->route};
                best.entry = current->entry;
                best.hasEntry = current->hasEntry;
            }
        }
        return best;
    }

    void printTree() const {
        cout << "\n===== Compressed IPv4 Prefix Trie =====\n";
        printNode(root.get(), 0);
    }

    static string formatIP(uint32_t ip) { return ipToString(ip); }
};

static uint32_t makeIP(int a, int b, int c, int d) {
    if (a < 0 || a > 255 || b < 0 || b > 255 ||
        c < 0 || c > 255 || d < 0 || d > 255) {
        throw invalid_argument("IPv4 octets must be in range 0..255");
    }
    return (static_cast<uint32_t>(a) << 24) |
           (static_cast<uint32_t>(b) << 16) |
           (static_cast<uint32_t>(c) << 8) |
            static_cast<uint32_t>(d);
}

struct Router {
    int routerId;
    PatriciaLPM forwardingTable;

    explicit Router(int id) : routerId(id) {}
};

struct Edge {
    int destination;
    int weight;
};

struct ConnectedPrefix {
    uint32_t network;
    int prefixLength;
};

struct DijkstraResult {
    vector<long long> dist;
    vector<int> parent;
};

struct PacketForwardingResult {
    bool delivered = false;
    bool dropped = false;
    string reason;
    vector<int> path;
    int totalCost = 0;
};

struct PacketRequest {
    string packetId;
    int sourceRouter;
    uint32_t destinationIP;
    int ttl = 32;
};

struct BatchSimulationStats {
    int totalPackets = 0;
    int deliveredPackets = 0;
    int droppedPackets = 0;
    int totalDeliveredHops = 0;
    int maximumDeliveredHops = 0;
    long long totalForwardingCost = 0;
    long long totalDeliveredCost = 0;
};

class Network {
private:
    vector<Router> routers;
    vector<vector<Edge>> adj;
    vector<vector<ConnectedPrefix>> connectedNetworks;
    vector<bool> routerActive;

    static uint32_t maskForPrefix(int prefixLength) {
        if (prefixLength == 0) return 0U;
        return 0xFFFFFFFFU << (32 - prefixLength);
    }

public:
    explicit Network(int routerCount)
        : adj(routerCount), connectedNetworks(routerCount),
          routerActive(routerCount, true) {
        if (routerCount <= 0) {
            throw invalid_argument("Router count must be positive");
        }
        routers.reserve(routerCount);
        for (int i = 0; i < routerCount; ++i) {
            routers.emplace_back(i);
        }
    }

    // Add an undirected link. Duplicate links are rejected so the graph
    // always has one unambiguous weight for each router pair.
    void addEdge(int u, int v, int weight) {
        const int n = static_cast<int>(routers.size());
        if (u < 0 || v < 0 || u >= n || v >= n || u == v) {
            throw out_of_range("Invalid router IDs in addEdge");
        }
        if (weight < 0) {
            throw invalid_argument("Dijkstra requires non-negative weights");
        }
        for (const Edge& edge : adj[u]) {
            if (edge.destination == v) {
                throw invalid_argument("Link already exists; use updateEdgeWeight");
            }
        }
        adj[u].push_back({v, weight});
        adj[v].push_back({u, weight});
        generateRoutingTables();
    }

    // Remove a link in both directions. Returns false if it did not exist.
    bool removeEdge(int u, int v) {
        const int n = static_cast<int>(routers.size());
        if (u < 0 || v < 0 || u >= n || v >= n || u == v) {
            throw out_of_range("Invalid router IDs in removeEdge");
        }

        bool removed = false;
        vector<Edge>& fromU = adj[u];
        for (vector<Edge>::iterator it = fromU.begin(); it != fromU.end(); ) {
            if (it->destination == v) {
                it = fromU.erase(it);
                removed = true;
            } else {
                ++it;
            }
        }

        vector<Edge>& fromV = adj[v];
        for (vector<Edge>::iterator it = fromV.begin(); it != fromV.end(); ) {
            if (it->destination == u) {
                it = fromV.erase(it);
            } else {
                ++it;
            }
        }

        if (removed) generateRoutingTables();
        return removed;
    }

    // Change an existing undirected link's weight and rebuild all routes.
    bool updateEdgeWeight(int u, int v, int newWeight) {
        const int n = static_cast<int>(routers.size());
        if (u < 0 || v < 0 || u >= n || v >= n || u == v) {
            throw out_of_range("Invalid router IDs in updateEdgeWeight");
        }
        if (newWeight < 0) {
            throw invalid_argument("Dijkstra requires non-negative weights");
        }

        bool updatedU = false;
        bool updatedV = false;
        for (Edge& edge : adj[u]) {
            if (edge.destination == v) {
                edge.weight = newWeight;
                updatedU = true;
            }
        }
        for (Edge& edge : adj[v]) {
            if (edge.destination == u) {
                edge.weight = newWeight;
                updatedV = true;
            }
        }

        if (updatedU != updatedV) {
            throw logic_error("Network graph has an inconsistent undirected link");
        }
        if (updatedU) generateRoutingTables();
        return updatedU;
    }

    void addConnectedNetwork(int routerId, uint32_t network,
                             int prefixLength) {
        if (routerId < 0 || routerId >= static_cast<int>(routers.size())) {
            throw out_of_range("Invalid router ID in addConnectedNetwork");
        }
        if (prefixLength < 0 || prefixLength > 32) {
            throw invalid_argument("Prefix length must be between 0 and 32");
        }
        const uint32_t mask = maskForPrefix(prefixLength);
        if ((network & mask) != network) {
            throw invalid_argument("Connected network is not canonical for prefix");
        }
        connectedNetworks[routerId].push_back({network, prefixLength});
        generateRoutingTables();
    }

    DijkstraResult dijkstra(int source) const {
        const int n = static_cast<int>(routers.size());
        if (source < 0 || source >= n) {
            throw out_of_range("Invalid Dijkstra source");
        }

        const long long INF = numeric_limits<long long>::max();
        DijkstraResult result;
        result.dist.assign(n, INF);
        result.parent.assign(n, -1);

        // An inactive router cannot run routing calculations or act as a source.
        if (!routerActive[source]) return result;

        using State = pair<long long, int>;
        priority_queue<State, vector<State>, greater<State>> pq;
        result.dist[source] = 0;
        pq.push({0, source});

        while (!pq.empty()) {
            const State current = pq.top();
            pq.pop();

            const long long currentDistance = current.first;
            const int u = current.second;

            if (currentDistance != result.dist[u]) continue;

            for (const Edge& edge : adj[u]) {
                const int v = edge.destination;
                // Links to failed routers are treated as unavailable.
                if (!routerActive[v]) continue;
                const long long weight = edge.weight;
                if (currentDistance > INF - weight) continue;

                const long long candidate = currentDistance + weight;
                if (candidate < result.dist[v]) {
                    result.dist[v] = candidate;
                    result.parent[v] = u;
                    pq.push({candidate, v});
                }
            }
        }
        return result;
    }

    // Returns the first router after source on the shortest path to destination.
    int getNextHop(int source, int destination,
                   const vector<int>& parent) const {
        if (source == destination) return -1;
        if (destination < 0 || destination >= static_cast<int>(parent.size())) {
            return -1;
        }

        int current = destination;
        int steps = 0;
        while (current != -1 && parent[current] != source) {
            current = parent[current];
            // Defensive guard against malformed/cyclic parent data.
            if (++steps > static_cast<int>(parent.size())) return -1;
        }
        return current;
    }

    void generateRoutingTables() {
        // Remove old generated entries before rebuilding all tables.
        for (Router& router : routers) {
            router.forwardingTable.clear();
        }

        for (int source = 0; source < static_cast<int>(routers.size()); ++source) {
            if (!routerActive[source]) continue;
            const DijkstraResult result = dijkstra(source);

            for (int owner = 0; owner < static_cast<int>(routers.size()); ++owner) {
                if (!routerActive[owner] ||
                    result.dist[owner] == numeric_limits<long long>::max()) {
                    continue; // No path from source to this network owner.
                }

                for (const ConnectedPrefix& prefix : connectedNetworks[owner]) {
                    RouteEntry entry;
                    entry.network = prefix.network;
                    entry.prefixLength = prefix.prefixLength;
                    entry.cost = result.dist[owner];

                    if (source == owner) {
                        entry.nextHop = -1;
                        entry.isConnected = true;
                    } else {
                        entry.nextHop = getNextHop(source, owner, result.parent);
                        if (entry.nextHop == -1) continue;
                        entry.isConnected = false;
                    }

                    const uint32_t mask = maskForPrefix(entry.prefixLength);
                    const auto status = routers[source].forwardingTable.insert(
                        entry.network, mask, entry);

                    if (status != PatriciaLPM::InsertResult::Inserted) {
                        cerr << "Could not install "
                             << PatriciaLPM::formatIP(entry.network) << '/'
                             << entry.prefixLength << " at router " << source
                             << "; insert status=" << static_cast<int>(status)
                             << '\n';
                    }
                }
            }
        }
    }

    const PatriciaLPM& getForwardingTable(int routerId) const {
        if (routerId < 0 || routerId >= static_cast<int>(routers.size())) {
            throw out_of_range("Invalid router ID in getForwardingTable");
        }
        return routers[routerId].forwardingTable;
    }

    int routerCount() const {
        return static_cast<int>(routers.size());
    }

    // Mark a router failed. Its links become unavailable to Dijkstra, and all
    // forwarding tables are rebuilt so traffic can use alternate paths.
    bool failRouter(int routerId) {
        if (routerId < 0 || routerId >= static_cast<int>(routers.size())) {
            throw out_of_range("Invalid router ID in failRouter");
        }
        if (!routerActive[routerId]) return false;
        routerActive[routerId] = false;
        generateRoutingTables();
        return true;
    }

    // Restore a failed router and recalculate the network routes.
    bool recoverRouter(int routerId) {
        if (routerId < 0 || routerId >= static_cast<int>(routers.size())) {
            throw out_of_range("Invalid router ID in recoverRouter");
        }
        if (routerActive[routerId]) return false;
        routerActive[routerId] = true;
        generateRoutingTables();
        return true;
    }

    bool isRouterActive(int routerId) const {
        if (routerId < 0 || routerId >= static_cast<int>(routers.size())) {
            throw out_of_range("Invalid router ID in isRouterActive");
        }
        return routerActive[routerId];
    }

    // Simulate hop-by-hop forwarding. Each router independently performs
    // an LPM lookup in its own Patricia forwarding table.
    PacketForwardingResult forwardPacket(int sourceRouter,
                                         uint32_t destinationIP,
                                         int ttl = 32) const {
        PacketForwardingResult result;
        const int n = static_cast<int>(routers.size());

        if (sourceRouter < 0 || sourceRouter >= n) {
            result.dropped = true;
            result.reason = "Invalid source router";
            return result;
        }
        if (ttl <= 0) {
            result.dropped = true;
            result.reason = "TTL must be greater than zero";
            return result;
        }

        if (!routerActive[sourceRouter]) {
            result.dropped = true;
            result.reason = "Source router is down";
            return result;
        }

        int currentRouter = sourceRouter;
        int hopsUsed = 0;

        while (true) {
            if (!routerActive[currentRouter]) {
                result.dropped = true;
                result.reason = "Router " + to_string(currentRouter) + " is down";
                return result;
            }
            result.path.push_back(currentRouter);

            const PatriciaLPM::Match match =
                routers[currentRouter].forwardingTable.lookup(destinationIP);

            if (!match.found) {
                result.dropped = true;
                result.reason = "No matching route at router " +
                                to_string(currentRouter);
                return result;
            }
            if (!match.hasEntry) {
                result.dropped = true;
                result.reason = "Matched route has no forwarding information";
                return result;
            }

            const RouteEntry& route = match.entry;

            // The packet has reached the router that owns this connected prefix.
            if (route.isConnected) {
                result.delivered = true;
                result.reason = "Destination network reached";
                return result;
            }

            if (hopsUsed >= ttl) {
                result.dropped = true;
                result.reason = "TTL expired";
                return result;
            }

            const int nextHop = route.nextHop;
            if (nextHop < 0 || nextHop >= n) {
                result.dropped = true;
                result.reason = "Invalid next hop at router " +
                                to_string(currentRouter);
                return result;
            }

            // A forwarding-table entry must point to a directly connected router.
            bool isNeighbor = false;
            int linkCost = 0;
            for (const Edge& edge : adj[currentRouter]) {
                if (edge.destination == nextHop) {
                    isNeighbor = true;
                    linkCost = edge.weight;
                    break;
                }
            }
            if (!isNeighbor) {
                result.dropped = true;
                result.reason = "Next hop is not a direct neighbor of router " +
                                to_string(currentRouter);
                return result;
            }

            result.totalCost += linkCost;
            ++hopsUsed;
            currentRouter = nextHop;
        }
    }
};

static void printGeneratedRoutes(const Network& network) {
    const vector<pair<uint32_t, int>> destinations = {
        {makeIP(10, 0, 0, 1), 8},
        {makeIP(172, 16, 0, 1), 16},
        {makeIP(192, 168, 1, 1), 24}
    };

    cout << "\n===== Generated Forwarding Tables =====\n";
    for (int router = 0; router < network.routerCount(); ++router) {
        cout << "\nRouter " << router << ":\n";
        const PatriciaLPM& table = network.getForwardingTable(router);

        for (const auto& destination : destinations) {
            const auto match = table.lookup(destination.first);
            if (!match.found || !match.hasEntry) continue;

            const RouteEntry& entry = match.entry;
            cout << "  " << PatriciaLPM::formatIP(entry.network)
                 << '/' << entry.prefixLength << " -> ";
            if (entry.isConnected) cout << "CONNECTED";
            else cout << "Router " << entry.nextHop;
            cout << " (cost " << entry.cost << ")\n";
        }
    }
}

static BatchSimulationStats simulatePacketBatch(
    const Network& network, const vector<PacketRequest>& packets) {
    BatchSimulationStats stats;
    stats.totalPackets = static_cast<int>(packets.size());

    cout << "\n===== Multiple Packet Simulation =====\n";
    for (const PacketRequest& packet : packets) {
        const PacketForwardingResult result = network.forwardPacket(
            packet.sourceRouter, packet.destinationIP, packet.ttl);

        cout << "\n" << packet.packetId << ": Router "
             << packet.sourceRouter << " -> "
             << PatriciaLPM::formatIP(packet.destinationIP) << '\n';
        cout << "Path: ";
        if (result.path.empty()) cout << "(no forwarding)";
        for (size_t i = 0; i < result.path.size(); ++i) {
            if (i) cout << " -> ";
            cout << result.path[i];
        }
        const int hops = result.path.empty()
            ? 0 : static_cast<int>(result.path.size()) - 1;
        cout << "\nStatus: " << (result.delivered ? "DELIVERED" : "DROPPED")
             << "\nReason: " << result.reason
             << "\nHops used: " << hops
             << "\nForwarding cost: " << result.totalCost << '\n';

        if (result.delivered) {
            ++stats.deliveredPackets;
            stats.totalDeliveredHops += hops;
            stats.totalDeliveredCost += result.totalCost;
            if (hops > stats.maximumDeliveredHops) {
                stats.maximumDeliveredHops = hops;
            }
        } else {
            ++stats.droppedPackets;
        }
        // Include partial forwarding cost from dropped packets in the total.
        stats.totalForwardingCost += result.totalCost;
    }

    const double deliveryRatio = stats.totalPackets == 0 ? 0.0
        : 100.0 * stats.deliveredPackets / stats.totalPackets;
    const double dropRatio = stats.totalPackets == 0 ? 0.0
        : 100.0 * stats.droppedPackets / stats.totalPackets;
    const double averageHops = stats.deliveredPackets == 0 ? 0.0
        : static_cast<double>(stats.totalDeliveredHops) / stats.deliveredPackets;
    const double averageDeliveredCost = stats.deliveredPackets == 0 ? 0.0
        : static_cast<double>(stats.totalDeliveredCost) / stats.deliveredPackets;
    const double averageCostPerPacket = stats.totalPackets == 0 ? 0.0
        : static_cast<double>(stats.totalForwardingCost) / stats.totalPackets;

    cout << "\n----- Batch Summary -----\n"
         << "Total packets: " << stats.totalPackets
         << "\nDelivered: " << stats.deliveredPackets
         << "\nDropped: " << stats.droppedPackets
         << "\nDelivery ratio: " << deliveryRatio << "%"
         << "\nAverage hops (delivered packets): " << averageHops
         << "\nTotal forwarding cost: " << stats.totalForwardingCost << '\n';

    cout << "\n===== Network Performance Statistics =====\n"
         << "Total packets processed: " << stats.totalPackets
         << "\nSuccessfully delivered packets: " << stats.deliveredPackets
         << "\nDropped packets: " << stats.droppedPackets
         << "\nPacket delivery ratio: " << deliveryRatio << "%"
         << "\nPacket drop ratio: " << dropRatio << "%"
         << "\nAverage hop count (delivered packets): " << averageHops
         << "\nMaximum hop count (delivered packets): "
         << stats.maximumDeliveredHops
         << "\nTotal forwarding cost (all packets): "
         << stats.totalForwardingCost
         << "\nAverage forwarding cost (delivered packets): "
         << averageDeliveredCost
         << "\nAverage forwarding cost (all packets): "
         << averageCostPerPacket << '\n';
    return stats;
}

// Reference implementation used by randomized self-tests.
struct RefRoute {
    uint32_t network;
    uint32_t mask;
    int prefix;
    string route;
};

static bool referenceLookup(const vector<RefRoute>& routes, uint32_t ip,
                           RefRoute& best) {
    bool found = false;
    int bestPrefix = -1;
    for (const auto& entry : routes) {
        if ((ip & entry.mask) == entry.network && entry.prefix > bestPrefix) {
            best = entry;
            bestPrefix = entry.prefix;
            found = true;
        }
    }
    return found;
}

static bool runSelfTests() {
    // Deterministic edge cases.
    PatriciaLPM trie;
    vector<RefRoute> reference;

    auto add = [&](uint32_t network, int prefix, const string& name) {
        uint32_t mask = prefix == 0 ? 0U : (0xFFFFFFFFU << (32 - prefix));
        auto result = trie.insert(network, mask, name);
        if (result == PatriciaLPM::InsertResult::Inserted)
            reference.push_back({network, mask, prefix, name});
        return result;
    };

    if (add(makeIP(0,0,0,0), 0, "default") != PatriciaLPM::InsertResult::Inserted) return false;
    if (add(makeIP(10,0,0,0), 8, "net10") != PatriciaLPM::InsertResult::Inserted) return false;
    if (add(makeIP(10,1,0,0), 16, "net10-1") != PatriciaLPM::InsertResult::Inserted) return false;
    if (add(makeIP(10,1,2,0), 24, "net10-1-2") != PatriciaLPM::InsertResult::Inserted) return false;
    if (add(makeIP(192,168,1,0), 24, "lan") != PatriciaLPM::InsertResult::Inserted) return false;
    if (add(makeIP(192,168,1,10), 32, "host") != PatriciaLPM::InsertResult::Inserted) return false;

    // Duplicate exact prefix is rejected and does not replace the original.
    if (add(makeIP(10,1,0,0), 16, "duplicate") != PatriciaLPM::InsertResult::DuplicatePrefix) return false;

    // Invalid non-contiguous mask and non-canonical network are rejected.
    if (trie.insert(makeIP(10,0,0,0), makeIP(255,0,255,0), "bad-mask") != PatriciaLPM::InsertResult::InvalidMask) return false;
    if (trie.insert(makeIP(10,1,2,3), makeIP(255,255,255,0), "bad-network") != PatriciaLPM::InsertResult::InvalidNetwork) return false;

    const vector<pair<uint32_t, string>> cases = {
        {makeIP(10,1,2,50), "net10-1-2"},
        {makeIP(10,1,3,50), "net10-1"},
        {makeIP(10,2,3,50), "net10"},
        {makeIP(192,168,1,10), "host"},
        {makeIP(192,168,1,11), "lan"},
        {makeIP(8,8,8,8), "default"}
    };
    for (const auto& test : cases) {
        auto result = trie.lookup(test.first);
        if (!result.found || result.route != test.second) return false;
    }

    // Randomized differential test against exhaustive LPM lookup.
    mt19937_64 rng(0xC0FFEE1234ULL);
    PatriciaLPM randomTrie;
    vector<RefRoute> randomReference;
    for (int i = 0; i < 3000; ++i) {
        uint32_t raw = static_cast<uint32_t>(rng());
        int prefix = static_cast<int>(rng() % 33);
        uint32_t mask = prefix == 0 ? 0U : (0xFFFFFFFFU << (32 - prefix));
        uint32_t network = raw & mask;
        string name = "r" + to_string(i);
        auto status = randomTrie.insert(network, mask, name);
        if (status == PatriciaLPM::InsertResult::Inserted)
            randomReference.push_back({network, mask, prefix, name});
    }

    for (int i = 0; i < 20000; ++i) {
        uint32_t ip = static_cast<uint32_t>(rng());
        RefRoute expected{};
        bool expectedFound = referenceLookup(randomReference, ip, expected);
        auto actual = randomTrie.lookup(ip);
        if (actual.found != expectedFound) return false;
        if (expectedFound && (actual.route != expected.route ||
                              actual.prefixLength != expected.prefix ||
                              actual.network != expected.network)) return false;
    }

    return true;
}


static bool runComprehensiveEdgeCaseTests() {
    int passed = 0;
    int failed = 0;
    const auto check = [&](const string& name, bool condition) {
        cout << (condition ? "[PASS] " : "[FAIL] ") << name << '\n';
        if (condition) ++passed;
        else ++failed;
    };
    const auto throwsException = [](const function<void()>& operation) {
        try { operation(); }
        catch (const exception&) { return true; }
        return false;
    };

    cout << "\n===== Comprehensive Edge Case Tests =====\n";

    check("Reject zero-router network", throwsException([]() { Network invalid(0); }));
    check("Reject IPv4 octet outside 0..255", throwsException([]() { makeIP(256, 1, 2, 3); }));

    Network testNetwork(3);
    testNetwork.addEdge(0, 1, 0); // Zero-cost links are valid for Dijkstra.
    testNetwork.addEdge(1, 2, 5);
    testNetwork.addConnectedNetwork(2, makeIP(203, 0, 113, 0), 24);

    const uint32_t validDestination = makeIP(203, 0, 113, 9);
    const PacketForwardingResult normal =
        testNetwork.forwardPacket(0, validDestination, 32);
    check("Forward over a zero-cost link", normal.delivered &&
          normal.path == vector<int>({0, 1, 2}) && normal.totalCost == 5);

    const PacketForwardingResult ttlZero =
        testNetwork.forwardPacket(0, validDestination, 0);
    check("Reject TTL equal to zero", ttlZero.dropped &&
          ttlZero.reason == "TTL must be greater than zero");

    const PacketForwardingResult ttlOne =
        testNetwork.forwardPacket(0, validDestination, 1);
    check("Drop packet when TTL expires before destination", ttlOne.dropped &&
          ttlOne.reason == "TTL expired" && ttlOne.path == vector<int>({0, 1}));

    const PacketForwardingResult unknown =
        testNetwork.forwardPacket(0, makeIP(198, 51, 100, 7), 32);
    check("Drop packet when no route matches", unknown.dropped &&
          unknown.reason.find("No matching route") == 0);

    const PacketForwardingResult invalidSource =
        testNetwork.forwardPacket(9, validDestination, 32);
    check("Reject invalid source router ID", invalidSource.dropped &&
          invalidSource.reason == "Invalid source router");

    check("Reject duplicate link", throwsException([&]() {
        testNetwork.addEdge(0, 1, 4);
    }));
    check("Reject negative link weight", throwsException([&]() {
        testNetwork.addEdge(0, 2, -1);
    }));
    check("Reject self-link", throwsException([&]() {
        testNetwork.addEdge(1, 1, 1);
    }));
    check("Reject invalid router ID in link operation", throwsException([&]() {
        testNetwork.addEdge(0, 9, 1);
    }));
    check("Return false when removing a missing link",
          !testNetwork.removeEdge(0, 2));
    check("Return false when updating a missing link",
          !testNetwork.updateEdgeWeight(0, 2, 7));
    check("Reject negative updated link weight", throwsException([&]() {
        testNetwork.updateEdgeWeight(0, 1, -2);
    }));
    check("Reject invalid connected-prefix length", throwsException([&]() {
        testNetwork.addConnectedNetwork(0, makeIP(10, 0, 0, 0), 33);
    }));
    check("Reject non-canonical connected network", throwsException([&]() {
        testNetwork.addConnectedNetwork(0, makeIP(10, 1, 0, 0), 8);
    }));

    check("Fail router successfully", testNetwork.failRouter(1));
    const PacketForwardingResult disconnected =
        testNetwork.forwardPacket(0, validDestination, 32);
    check("Drop packet when destination becomes unreachable",
          disconnected.dropped && disconnected.path == vector<int>({0}) &&
          disconnected.reason.find("No matching route") == 0);
    check("Reject repeated router failure", !testNetwork.failRouter(1));
    check("Recover router successfully", testNetwork.recoverRouter(1));
    const PacketForwardingResult recovered =
        testNetwork.forwardPacket(0, validDestination, 32);
    check("Restore forwarding after router recovery", recovered.delivered &&
          recovered.path == vector<int>({0, 1, 2}) && recovered.totalCost == 5);
    check("Reject repeated router recovery", !testNetwork.recoverRouter(1));
    check("Reject invalid router ID when failing", throwsException([&]() {
        testNetwork.failRouter(9);
    }));

    cout << "Edge-case test summary: " << passed << " passed, "
         << failed << " failed, " << (passed + failed) << " total.\n";
    return failed == 0;
}

int main() {
    if (!runSelfTests()) {
        cerr << "PATRICIA SELF-TEST FAILED\n";
        return 1;
    }
    cout << "Patricia self-tests passed: boundary cases + 20,000 randomized lookups.\n";
    if (!runComprehensiveEdgeCaseTests()) {
        cerr << "COMPREHENSIVE EDGE-CASE TESTS FAILED\n";
        return 1;
    }

    // Four-router weighted topology: A=0, B=1, C=2, D=3.
    Network network(4);
    network.addEdge(0, 1, 2); // A-B
    network.addEdge(0, 2, 1); // A-C
    network.addEdge(1, 3, 2); // B-D
    network.addEdge(2, 3, 2); // C-D

    // Connected IPv4 networks.
    network.addConnectedNetwork(1, makeIP(10, 0, 0, 0), 8);
    network.addConnectedNetwork(2, makeIP(172, 16, 0, 0), 16);
    network.addConnectedNetwork(3, makeIP(192, 168, 1, 0), 24);

    network.generateRoutingTables();
    printGeneratedRoutes(network);

    // Packet-forwarding demonstrations.
    cout << "\n===== Packet Forwarding Simulation =====\n";

    const uint32_t destination1 = makeIP(192, 168, 1, 10);
    const PacketForwardingResult packet1 =
        network.forwardPacket(0, destination1);
    cout << "\nPacket: Router 0 -> "
         << PatriciaLPM::formatIP(destination1) << '\n';
    cout << "Path: ";
    for (size_t i = 0; i < packet1.path.size(); ++i) {
        if (i) cout << " -> ";
        cout << packet1.path[i];
    }
    cout << "\nStatus: " << (packet1.delivered ? "DELIVERED" : "DROPPED")
         << "\nReason: " << packet1.reason
         << "\nTotal link cost: " << packet1.totalCost << '\n';

    const uint32_t destination2 = makeIP(10, 1, 2, 3);
    const PacketForwardingResult packet2 =
        network.forwardPacket(0, destination2);
    cout << "\nPacket: Router 0 -> "
         << PatriciaLPM::formatIP(destination2) << '\n';
    cout << "Path: ";
    for (size_t i = 0; i < packet2.path.size(); ++i) {
        if (i) cout << " -> ";
        cout << packet2.path[i];
    }
    cout << "\nStatus: " << (packet2.delivered ? "DELIVERED" : "DROPPED")
         << "\nReason: " << packet2.reason
         << "\nTotal link cost: " << packet2.totalCost << '\n';

    const uint32_t unknownDestination = makeIP(8, 8, 8, 8);
    const PacketForwardingResult packet3 =
        network.forwardPacket(0, unknownDestination);
    cout << "\nPacket: Router 0 -> "
         << PatriciaLPM::formatIP(unknownDestination) << '\n';
    cout << "Path: ";
    for (size_t i = 0; i < packet3.path.size(); ++i) {
        if (i) cout << " -> ";
        cout << packet3.path[i];
    }
    cout << "\nStatus: " << (packet3.delivered ? "DELIVERED" : "DROPPED")
         << "\nReason: " << packet3.reason
         << "\nTotal link cost: " << packet3.totalCost << '\n';

    // Run a batch of packets on the original, fully recovered topology.
    // P7 intentionally has TTL=1, so its two-hop route expires at router 2.
    const vector<PacketRequest> packetBatch = {
        {"P1", 0, makeIP(192, 168, 1, 10), 32},
        {"P2", 1, makeIP(172, 16, 5, 4), 32},
        {"P3", 2, makeIP(10, 2, 3, 4), 32},
        {"P4", 3, makeIP(10, 9, 8, 7), 32},
        {"P5", 0, makeIP(8, 8, 8, 8), 32},
        {"P6", 0, makeIP(172, 16, 1, 1), 32},
        {"P7", 0, makeIP(192, 168, 1, 10), 1}
    };
    simulatePacketBatch(network, packetBatch);

    // Router failure and recovery demonstrations.
    cout << "\n===== Router Failure and Recovery Simulation =====\n";

    cout << "\n1. Fail router C (2)\n";
    network.failRouter(2);
    const PacketForwardingResult afterRouterFailure =
        network.forwardPacket(0, destination1);
    cout << "Updated packet path to 192.168.1.10: ";
    for (size_t i = 0; i < afterRouterFailure.path.size(); ++i) {
        if (i) cout << " -> ";
        cout << afterRouterFailure.path[i];
    }
    cout << "\nStatus: " << (afterRouterFailure.delivered ? "DELIVERED" : "DROPPED")
         << "\nReason: " << afterRouterFailure.reason
         << "\nTotal link cost: " << afterRouterFailure.totalCost << '\n';

    cout << "\n2. Recover router C (2)\n";
    network.recoverRouter(2);
    const PacketForwardingResult afterRouterRecovery =
        network.forwardPacket(0, destination1);
    cout << "Updated packet path to 192.168.1.10: ";
    for (size_t i = 0; i < afterRouterRecovery.path.size(); ++i) {
        if (i) cout << " -> ";
        cout << afterRouterRecovery.path[i];
    }
    cout << "\nStatus: " << (afterRouterRecovery.delivered ? "DELIVERED" : "DROPPED")
         << "\nReason: " << afterRouterRecovery.reason
         << "\nTotal link cost: " << afterRouterRecovery.totalCost << '\n';

    // Dynamic topology demonstrations. Every successful graph change
    // automatically recalculates shortest paths and rebuilds forwarding tables.
    cout << "\n===== Dynamic Topology Changes =====\n";
    cout << "\n1. Increase link cost A-C (0-2) from 1 to 5\n";
    if (network.updateEdgeWeight(0, 2, 5)) {
        const PacketForwardingResult afterWeightChange =
            network.forwardPacket(0, destination1);
        cout << "Updated packet path to 192.168.1.10: ";
        for (size_t i = 0; i < afterWeightChange.path.size(); ++i) {
            if (i) cout << " -> ";
            cout << afterWeightChange.path[i];
        }
        cout << "\nStatus: " << (afterWeightChange.delivered ? "DELIVERED" : "DROPPED")
             << "\nTotal link cost: " << afterWeightChange.totalCost << '\n';
    }

    cout << "\n2. Remove link B-D (1-3)\n";
    if (network.removeEdge(1, 3)) {
        const PacketForwardingResult afterLinkRemoval =
            network.forwardPacket(0, destination1);
        cout << "Updated packet path to 192.168.1.10: ";
        for (size_t i = 0; i < afterLinkRemoval.path.size(); ++i) {
            if (i) cout << " -> ";
            cout << afterLinkRemoval.path[i];
        }
        cout << "\nStatus: " << (afterLinkRemoval.delivered ? "DELIVERED" : "DROPPED")
             << "\nTotal link cost: " << afterLinkRemoval.totalCost << '\n';
    }

    cout << "\n3. Add a new direct link A-D (0-3) with cost 1\n";
    network.addEdge(0, 3, 1);
    const PacketForwardingResult afterLinkAddition =
        network.forwardPacket(0, destination1);
    cout << "Updated packet path to 192.168.1.10: ";
    for (size_t i = 0; i < afterLinkAddition.path.size(); ++i) {
        if (i) cout << " -> ";
        cout << afterLinkAddition.path[i];
    }
    cout << "\nStatus: " << (afterLinkAddition.delivered ? "DELIVERED" : "DROPPED")
         << "\nTotal link cost: " << afterLinkAddition.totalCost << '\n';

    return 0;
}
