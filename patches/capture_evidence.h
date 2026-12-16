// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include <libsinsp/sinsp.h>
#include <libsinsp/eventformatter.h>
#include <libsinsp/plugin_filtercheck.h>
#include <libsinsp/plugin_manager.h>

#include "network_evidence.h"
#include <libsinsp/fdinfo.h>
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
        connection = formatter(inspector,
            "*%fd.sip %fd.sport %fd.l4proto %proc.pid %proc.name %proc.exepath %user.name %evt.type %evt.rawres");
        address = formatter(inspector, "%fd.sip");
        endpoint = sinsp_filter_compiler(&inspector,
            "fd.sport>0 and (fd.l4proto=udp or (evt.type=connect and fd.l4proto=tcp))").compile();
        container = formatter(inspector, "*%container.id %container.name %container.image.repository %container.image.tag");
        write_open = sinsp_filter_compiler(&inspector,
            "evt.is_open_write=true and fd.typechar=f and fd.num>=0").compile();
        dns = sinsp_filter_compiler(&inspector, "fd.sport=53 and fd.l4proto=udp").compile();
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
            if (client(evt) && endpoint->run(evt)) {
                network(evt, name == "connect");
            }
        } else if (name == "recvmsg" || name == "read" || name == "recv" || name == "recvfrom") {
            if (evt->get_syscall_return_value() > 0 && client(evt) && dns->run(evt)) {
                observe_dns(evt);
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

private:
    static bool client(sinsp_evt *evt) {
        const auto *fd = evt->get_fd_info();
        return fd && fd->is_role_client();
    }

    static strato_network::process_id identity(sinsp_evt *evt) {
        auto *thread = evt->get_thread_info();
        auto *main = thread ? thread->get_main_thread() : nullptr;
        if (!main) return {};
        return {main->m_pid, main->m_clone_ts};
    }

    void network(sinsp_evt *evt, bool connect) {
        std::string ip;
        if (!address->tostring_withformat(evt, ip, sinsp_evt_formatter::OF_NORMAL) ||
            ip.empty() || ip == "0.0.0.0" || ip == "::") return;
        const auto domain = answers.lookup(identity(evt), ip, evt->get_ts());
        std::string extra = "\"result\":\"";
        extra += strato_network::outcome(connect, evt->get_syscall_return_value());
        extra += "\"";
        if (!domain.empty()) extra += ",\"dns.domain\":\"" + domain + "\"";
        emit_network("connection", evt, extra);
    }

    void observe_dns(sinsp_evt *evt) {
        const auto *data = evt->get_param_by_name("data");
        if (!data || !data->data()) return;
        const auto dns_response = strato_network::packet(
            reinterpret_cast<const uint8_t *>(data->data()), data->len()).parse();
        if (dns_response.domain.empty()) return;
        answers.remember(identity(evt), dns_response, evt->get_ts());
        const auto question = "\"domain\":\"" + dns_response.domain + "\"";
        if (dns_response.addresses.empty()) {
            emit_network("dns", evt, question);
        }
        for (const auto &item : dns_response.addresses) {
            emit_network("dns", evt, question + ",\"answer\":\"" + item.ip +
                         "\",\"ttl\":" + std::to_string(item.ttl));
        }
    }

    void emit_network(const char *kind, sinsp_evt *evt, const std::string &extra) {
        // libsinsp escapes all process fields. Additional strings are restricted
        // to validated DNS labels, inet_ntop output and fixed result values.
        std::string row;
        if (!connection->tostring(evt, row) || row.size() < 3 || row.back() != '}') return;
        row.pop_back();
        append(std::string("{\"") + kind + "\":" + row + ",\"timestamp_ns\":" +
               std::to_string(evt->get_ts()) + "," + extra + "}}");
    }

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
    formatter_ptr process, file, connection, address, container;
    strato_network::cache answers;
    std::unique_ptr<sinsp_filter> write_open, dns, endpoint;
    std::ofstream output;
    std::unordered_set<std::string> seen;
    size_t count = 0;
};
