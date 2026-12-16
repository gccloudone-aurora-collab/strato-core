// SPDX-License-Identifier: GPL-2.0-or-later
#include "../patches/network_evidence.h"
#include <cassert>

using namespace strato_network;

int main() {
    assert(std::string(outcome(true, 0)) == "success");
    assert(std::string(outcome(false, 123)) == "success");
    assert(std::string(outcome(true, -EINPROGRESS)) == "pending");
    assert(std::string(outcome(true, -ECONNREFUSED)) == "failed");

    // A.test -> b.test -> 192.0.2.1. The alias expires first.
    std::vector<uint8_t> wire = {
        0,1,129,128,0,1,0,2,0,0,0,0,
        1,'A',4,'t','e','s','t',0,0,1,0,1,
        192,12,0,5,0,1,0,0,0,2,0,4,1,'b',192,14,
        192,36,0,1,0,1,0,0,0,60,0,4,192,0,2,1
    };
    auto parse = [&]() { return packet(wire.data(), wire.size()).parse(); };
    auto dns = parse();
    assert(dns.domain == "a.test" && dns.addresses.size() == 1);
    assert(dns.addresses.front().ip == "192.0.2.1" && dns.addresses.front().ttl == 2);
    for (size_t n = 0; n < wire.size(); ++n)
        assert(packet(wire.data(), n).parse().addresses.empty());

    cache records;
    process_id pid{100, 20};
    const std::string ip = "192.0.2.1";
    records.remember(pid, dns, 50);
    assert(records.lookup(pid, ip, 51) == "a.test");
    assert(records.lookup(pid, ip, 49).empty());
    assert(records.lookup(pid, ip, 2000000050ULL).empty());
    assert(records.lookup({100, 21}, ip, 51).empty());
    assert(records.lookup({101, 20}, ip, 51).empty());
    records.remember(pid, {"other.test", {{ip, 1}}}, 52);
    assert(records.lookup(pid, ip, 53).empty());
    assert(records.lookup(pid, ip, 1000000052ULL) == "a.test");
    records.remember(pid, {"a.test", {{ip, 0}}}, 1000000053ULL);
    assert(records.lookup(pid, ip, 1000000054ULL).empty());

    wire[41] = 12; // unrelated owner after alias
    assert(parse().addresses.empty());
    wire[41] = 40; // pointer loop
    assert(parse().addresses.empty());
    wire[41] = 36;
    wire[21] = wire[43] = 28;
    wire[51] = 16;
    wire.resize(52);
    wire.insert(wire.end(), {32,1,13,184,0,0,0,0,0,0,0,0,0,0,0,1});
    auto ipv6 = parse();
    assert(ipv6.addresses.size() == 1 && ipv6.addresses[0].ip == "2001:db8::1");
    wire[2] |= 2;
    assert(parse().addresses.empty());
    wire[2] = 1;
    assert(parse().domain.empty());
}
