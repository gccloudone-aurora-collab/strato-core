// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include <libsinsp/sinsp.h>
#include <libsinsp/eventformatter.h>
#include <libsinsp/plugin_filtercheck.h>
#include <libsinsp/plugin_manager.h>

#include <fstream>
#include <unordered_set>

// Optional private JSON Lines file. Select metadata from the same sinsp_evt that
// dumpcalls writes. No second inspector, syscall subscription or SCAP reader.
class capture_evidence {
public:
    capture_evidence(sinsp &inspector, const char *path) {
        output.exceptions(std::ios::failbit | std::ios::badbit);
        output.open(path, std::ios::out | std::ios::trunc);
        for (const auto &plugin : inspector.get_plugin_manager()->plugins()) {
            checks.add_filter_check(std::make_unique<sinsp_filter_check_plugin>(plugin));
        }
        process = formatter(inspector, "*%proc.name %proc.exepath %proc.aname[1] %proc.aexepath[1] %user.name");
        file = formatter(inspector, "*%fd.name %proc.name %proc.exepath %proc.aexepath[1] %user.name");
        connection = formatter(inspector, "*%fd.sip %fd.sport %proc.name %proc.exepath %user.name");
        container = formatter(inspector, "*%container.id %container.name %container.image.repository %container.image.tag");
        write_open = sinsp_filter_compiler(&inspector,
            "evt.is_open_write=true and fd.typechar=f and fd.num>=0").compile();
        dns = sinsp_filter_compiler(&inspector, "fd.rport=53 and fd.l4proto=udp").compile();
        output << "{\"schema\":1}\n" << std::flush;
    }

    void observe(sinsp_evt *evt) {
        if (!PPME_IS_EXIT(evt->get_type()) || !evt->is_syscall_event()) {
            return;
        }
        const std::string_view name(evt->get_name());
        if (name == "execve" || name == "execveat") {
            if (evt->get_syscall_return_value() == 0) {
                emit("process", *process, evt);
            }
        } else if (name == "open" || name == "openat" || name == "openat2" || name == "creat") {
            if (write_open->run(evt)) {
                emit("file", *file, evt);
            }
        } else if (name == "connect" || name == "sendto" || name == "sendmsg" || name == "sendmmsg") {
            emit("connection", *connection, evt);
        } else if (name == "recvmsg" || name == "read" || name == "recv" || name == "recvfrom") {
            if (dns->run(evt)) {
                const auto *data = evt->get_param_by_name("data");
                if (data && data->data()) {
                    const auto domain = question(reinterpret_cast<const uint8_t *>(data->data()), data->len());
                    if (!domain.empty()) {
                        append("{\"dns\":{\"domain\":\"" + domain + "\"}}");
                    }
                }
            }
        }

        // Retry on later events because plugin enrichment can arrive after exec.
        auto *thread = evt->get_thread_info();
        if (thread && (thread->is_in_pid_namespace() || name == "execve" || name == "execveat")) {
            emit("container", *container, evt);
        }
    }

    void finish() {
        output << "{\"complete\":" << count << "}\n";
        output.close();
    }

    // Only a complete, conventional single-question UDP response is useful.
    // Reject compressed, binary and truncated questions. Never serialize payloads.
    static std::string question(const uint8_t *data, size_t size) {
        if (size < 12 || !(data[2] & 0x80) || data[4] != 0 || data[5] != 1) {
            return {};
        }
        std::string domain;
        size_t pos = 12;
        while (pos < size) {
            const size_t length = data[pos++];
            if (!length) {
                return pos + 4 <= size && domain.size() <= 253 ? domain : std::string{};
            }
            if (length > 63 || pos + length > size) {
                return {};
            }
            if (!domain.empty()) {
                domain += '.';
            }
            for (size_t i = 0; i < length; ++i) {
                const auto c = data[pos++];
                if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '-' || c == '_')) {
                    return {};
                }
                domain += static_cast<char>(c);
            }
        }
        return {};
    }

private:
    using formatter_ptr = std::unique_ptr<sinsp_evt_formatter>;
    formatter_ptr formatter(sinsp &inspector, const char *fields) {
        auto result = std::make_unique<sinsp_evt_formatter>(&inspector, checks);
        result->set_format(sinsp_evt_formatter::OF_JSON, fields);
        return result;
    }

    void emit(const char *kind, sinsp_evt_formatter &fields, sinsp_evt *evt) {
        std::string row;
        if (fields.tostring(evt, row)) {
            append(std::string("{\"") + kind + "\":" + row + "}");
        }
    }

    void append(const std::string &row) {
        // Bound deduplication memory without dropping new observations.
        if (seen.insert(row).second) {
            output << row << '\n';
            ++count;
            if (seen.size() >= 16384) {
                seen.clear();
            }
        }
    }

    sinsp_filter_check_list checks;
    formatter_ptr process, file, connection, container;
    std::unique_ptr<sinsp_filter> write_open, dns;
    std::ofstream output;
    std::unordered_set<std::string> seen;
    size_t count = 0;
};
