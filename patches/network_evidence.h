// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include <arpa/inet.h>
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <map>
#include <string>
#include <tuple>
#include <vector>

namespace strato_network {
inline const char *outcome(bool connect, int64_t result) {
    if (connect && (result == -EINPROGRESS || result == -EALREADY)) {
        return "pending";
    }
    return result < 0 ? "failed" : "success";
}

struct answer {
    std::string ip;
    uint32_t ttl;
};

struct response {
    std::string domain;
    std::vector<answer> addresses;
};

class packet {
    const uint8_t *data;
    size_t size;

    uint16_t word(size_t pos) const {
        return (data[pos] << 8) | data[pos + 1];
    }

    // Follow bounded backward compression pointers. Advance the caller only
    // over the encoded name, never over the referenced suffix.
    bool name(size_t &pos, std::string &out) const {
        size_t cursor = pos;
        bool jumped = false;
        unsigned jumps = 0;
        while (cursor < size) {
            unsigned len = data[cursor++];
            if ((len & 0xc0) == 0xc0) {
                if (cursor >= size || ++jumps > 16) return false;
                size_t target = ((len & 63) << 8) | data[cursor];
                if (target < 12 || target >= cursor - 1) return false;
                if (!jumped) pos = cursor + 1;
                jumped = true;
                cursor = target;
                continue;
            }
            if (!len) {
                if (!jumped) pos = cursor;
                return !out.empty();
            }
            if (len > 63 || cursor + len > size) return false;
            if (!out.empty()) out += '.';
            if (out.size() + len > 253) return false;
            while (len--) {
                auto ch = data[cursor++];
                if (ch >= 'A' && ch <= 'Z') ch += 'a' - 'A';
                if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
                      ch == '-' || ch == '_')) return false;
                out += static_cast<char>(ch);
            }
        }
        return false;
    }

public:
    packet(const uint8_t *bytes, size_t length) : data(bytes), size(length) {}

    response parse() const {
        if (size < 12 || (data[2] & 0xf8) != 0x80 || word(4) != 1) return {};
        size_t pos = 12;
        response result;
        if (!name(pos, result.domain) || pos + 4 > size || word(pos + 2) != 1) return {};
        const auto query = word(pos);
        pos += 4;
        if ((data[2] & 2) || (data[3] & 15) || (query != 1 && query != 28)) return result;

        // Only accept addresses for this question or its ordered CNAME chain.
        // Commit answers together so a short capture cannot imply a unique match.
        std::string owner = result.domain;
        uint32_t lifetime = UINT32_MAX;
        std::vector<answer> addresses;
        for (unsigned i = 0; i < word(6); ++i) {
            std::string record;
            if (!name(pos, record) || pos + 10 > size) return result;
            const auto type = word(pos);
            const auto klass = word(pos + 2);
            const uint32_t ttl = (uint32_t(word(pos + 4)) << 16) | word(pos + 6);
            const size_t length = word(pos + 8);
            pos += 10;
            const size_t end = pos + length;
            if (end > size) return result;
            if (record == owner && klass == 1) {
                lifetime = std::min(lifetime, ttl > INT32_MAX ? 0u : ttl);
                if (type == 5) {
                    owner.clear();
                    if (!addresses.empty() || !name(pos, owner) || pos != end) return result;
                } else if (type == query) {
                    if (length != (type == 1 ? 4u : 16u)) return result;
                    char ip[INET6_ADDRSTRLEN];
                    if (!inet_ntop(type == 1 ? AF_INET : AF_INET6, data + pos, ip, sizeof(ip)))
                        return result;
                    addresses.push_back({ip, lifetime});
                }
            }
            pos = end;
        }
        for (auto &item : addresses) item.ttl = lifetime;
        result.addresses = std::move(addresses);
        return result;
    }
};

using process_id = std::pair<int64_t, uint64_t>;
class cache {
    struct observation { uint64_t time, duration; };
    using key = std::pair<process_id, std::string>;
    std::map<key, std::map<std::string, observation>> records;
    bool saturated = false;

public:
    void remember(process_id process, const response &dns, uint64_t now) {
        if (saturated || process.first <= 0 || !process.second) return;
        for (const auto &item : dns.addresses) {
            auto &names = records[{process, item.ip}];
            auto &entry = names[dns.domain];
            if (now >= entry.time) entry = {now, item.ttl * 1000000000ULL};
            // Don't turn ambiguous addresses into unique matches by eviction.
            if (records.size() > 4096 || names.size() > 16) {
                records.clear();
                saturated = true;
                return;
            }
        }
    }

    std::string lookup(process_id process, const std::string &ip, uint64_t now) const {
        auto it = records.find({process, ip});
        if (it == records.end()) return {};
        std::string match;
        for (const auto &row : it->second) {
            const auto &entry = row.second;
            if (now > entry.time && now - entry.time < entry.duration) {
                if (!match.empty()) return {};
                match = row.first;
            }
        }
        return match;
    }
};
} // namespace strato_network
