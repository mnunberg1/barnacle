// SPDX-License-Identifier: GPL-2.0
/*
 * Admin socket and HTTP listener: the request/reply protocol `barnacle` and the
 * PMM plugin speak to the daemon. They run on the admin thread; each command
 * runs on the event loop through on_loop().
 */
#include "daemon/daemon.h"

#include "kagent.skel.h"

#include <cstddef>
#include <map>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <dlfcn.h>
#include <functional>
#include <future>
#include <poll.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <event2/buffer.h>
#include <event2/event.h>
#include <event2/http.h>
#include <event2/keyvalq_struct.h>
#include <yaml-cpp/yaml.h>

namespace bncl::daemon {

void
reply_admin(int fd, std::string_view s) {
    if (fd < 0) {
        return;
    }
    size_t off = 0;
    while (off < s.size()) {
        ssize_t k = send(fd, s.data() + off, s.size() - off, MSG_NOSIGNAL);
        if (k <= 0) {
            break;
        }
        off += static_cast<size_t>(k);
    }
    close(fd);
}

namespace {

void
ev_admin(evutil_socket_t, short, void* arg) {
    static_cast<Daemon*>(arg)->on_admin_accept();
}

} // namespace

bool
Daemon::open_admin() {
    unlink(BNCL_ADMIN_SOCK);
    admin_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    sockaddr_un sun = {};
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", BNCL_ADMIN_SOCK);
    if (admin_fd < 0 || bind(admin_fd, reinterpret_cast<sockaddr*>(&sun), sizeof(sun)) ||
        listen(admin_fd, 16)) {
        fprintf(stderr, "daemon: admin socket: %s\n", strerror(errno));
        return false;
    }
    admin_ev = event_new(admin_base, admin_fd, EV_READ | EV_PERSIST, ev_admin, this);
    event_add(admin_ev, nullptr);
    return true;
}

bool
Daemon::on_loop(const std::function<void()>& fn) {
    std::promise<bool> done;
    std::future<bool> ran = done.get_future();
    {
        std::lock_guard<std::mutex> lk(qlock);
        if (loop_gone) {
            return false;
        }
        loop_calls.push_back({&fn, &done});
    }
    uint64_t one = 1;
    (void)!write(evfd, &one, sizeof(one));
    return ran.get();
}

void
Daemon::on_admin_stop() {
    event_base_loopbreak(admin_base);
}

void
Daemon::on_admin_accept() {
    int c = accept4(admin_fd, nullptr, nullptr, SOCK_CLOEXEC);
    if (c >= 0) {
        on_admin(c);
    }
}

bool
Daemon::find_ctrl(AgentConn& a) {
    if (!a.ctrl_addr) {
        void* h = dlopen((bindir + "/libbnclattach.so").c_str(), RTLD_NOW);
        unsigned long (*fn)(int, const char*) = nullptr;
        if (h) {
            fn = reinterpret_cast<unsigned long (*)(int, const char*)>(dlsym(h, "bncl_ctrl_addr"));
        }
        if (fn) {
            a.ctrl_addr = fn(a.pid, (bindir + "/libbnclagent.so").c_str());
        }
    }
    return a.ctrl_addr != 0;
}

bool
Daemon::get_enabled(AgentConn& a, bool& on) {
    int v = 0;
    if (!find_ctrl(a)) {
        return false;
    }
    iovec local = {&v, sizeof(v)};
    iovec remote = {reinterpret_cast<void*>(a.ctrl_addr + offsetof(bncl_ipc_ctrl, enabled)),
                    sizeof(v)};
    if (process_vm_readv(a.pid, &local, 1, &remote, 1, 0) != sizeof(v)) {
        return false;
    }
    on = v != 0;
    return true;
}

bool
Daemon::set_enabled(AgentConn& a, bool on) {
    if (!find_ctrl(a)) {
        return false;
    }
    int v = 0;
    if (on) {
        v = 1;
    }
    iovec local = {&v, sizeof(v)};
    iovec remote = {reinterpret_cast<void*>(a.ctrl_addr + offsetof(bncl_ipc_ctrl, enabled)),
                    sizeof(v)};
    return process_vm_writev(a.pid, &local, 1, &remote, 1, 0) == sizeof(v);
}

namespace {

/**
 * Splits a statement file into its YAML documents, verbatim. The text before
 * the first `---` line is the first document.
 * @param out filled with the documents, without their `---` lines
 */
void
split_docs(std::string_view text, std::vector<std::string>& out) {
    out.emplace_back();
    while (!text.empty()) {
        size_t end = text.find('\n');
        std::string_view ln = text.substr(0, end);
        if (ln == "---" || ln == "--- " || ln == "---\r") {
            out.emplace_back();
        } else {
            out.back().append(ln);
            out.back().push_back('\n');
        }
        if (end == std::string_view::npos) {
            break;
        }
        text.remove_prefix(end + 1);
    }
}

/**
 * @param doc one YAML document of a statement file
 * @param name filled with its statement's name, if it has one
 * @return whether the document is a statement
 */
bool
doc_name(const std::string& doc, std::string& name) {
    try {
        YAML::Node n = YAML::Load(doc);
        if (n && n["statement"] && n["statement"]["name"]) {
            name = n["statement"]["name"].as<std::string>();
            return true;
        }
    } catch (const YAML::Exception&) {
    }
    return false;
}

bool
read_text(const std::string& path, std::string& out) {
    char buf[4096];
    FILE* f = fopen(path.c_str(), "r");
    if (!f) {
        return false;
    }
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        out.append(buf, n);
    }
    fclose(f);
    return true;
}

/** Replaces `path` with `text` through a temporary file in the same directory. */
bool
write_text(const std::string& path, std::string_view text) {
    std::string tmp = path + ".tmp";
    FILE* f = fopen(tmp.c_str(), "w");
    if (!f) {
        return false;
    }
    bool ok = fwrite(text.data(), 1, text.size(), f) == text.size();
    if (fclose(f) != 0 || !ok || rename(tmp.c_str(), path.c_str()) != 0) {
        unlink(tmp.c_str());
        return false;
    }
    return true;
}

} // namespace

bool
Daemon::stmt_edit(bool add, std::string_view name, std::string_view query, std::string& err) {
    const std::string& path = cfg.statement_match_path;
    std::string old;
    std::vector<std::string> docs;
    std::string text;
    bool found = false;

    if (name.empty() || name.find_first_of(" \t\n") != std::string_view::npos) {
        err = "bad statement name";
        return false;
    }
    if (!read_text(path, old)) {
        err = "cannot read " + path;
        return false;
    }
    split_docs(old, docs);
    for (size_t ii = 0; ii < docs.size(); ii++) {
        std::string n;
        if (doc_name(docs[ii], n) && n == name) {
            found = true;
            continue;
        }
        if (ii > 0) {
            text += "---\n";
        }
        text += docs[ii];
    }
    if (add) {
        bncl::mysql::SqlQuery q;
        if (found) {
            err = "statement " + std::string(name) + " exists";
            return false;
        }
        if (!q.parse(query) || !q.build()) {
            err = "query is not a cacheable SELECT";
            return false;
        }
        YAML::Emitter e;
        e << YAML::BeginMap << YAML::Key << "statement" << YAML::Value << YAML::BeginMap;
        e << YAML::Key << "name" << YAML::Value << std::string(name);
        e << YAML::Key << "query" << YAML::Value << std::string(query);
        e << YAML::EndMap << YAML::EndMap;
        text = old;
        if (!text.empty() && text.back() != '\n') {
            text += "\n";
        }
        text += "---\n";
        text += e.c_str();
        text += "\n";
    } else if (!found) {
        err = "no statement " + std::string(name);
        return false;
    }
    if (!write_text(path, text)) {
        err = "cannot write " + path;
        return false;
    }
    if (!reload(err)) {
        std::string ignored;
        write_text(path, old);
        reload(ignored);
        return false;
    }
    return true;
}

bool
Daemon::conf_edit(std::string_view key, bool add, std::string_view val, std::string& err) {
    std::string old;
    std::string text;
    bool found = false;
    bool in_hijack = false;
    size_t insert_at = std::string::npos;

    if (val.empty() || val.find('\n') != std::string_view::npos) {
        err = "bad value";
        return false;
    }
    if (!read_text(conf_path, old)) {
        err = "cannot read " + conf_path;
        return false;
    }
    std::string_view rest(old);
    while (!rest.empty()) {
        size_t end = rest.find('\n');
        std::string_view ln = rest.substr(0, end);
        std::string_view t = ln;
        while (!t.empty() && (t.front() == ' ' || t.front() == '\t')) {
            t.remove_prefix(1);
        }
        if (t.starts_with("[")) {
            in_hijack = t.starts_with("[hijack]");
        }
        bool drop = false;
        if (in_hijack && t.starts_with(key)) {
            std::string_view v = t.substr(key.size());
            while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) {
                v.remove_prefix(1);
            }
            if (v.starts_with("=")) {
                v.remove_prefix(1);
                while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) {
                    v.remove_prefix(1);
                }
                while (!v.empty() && (v.back() == ' ' || v.back() == '\r')) {
                    v.remove_suffix(1);
                }
                if (v == val) {
                    found = true;
                    drop = !add;
                }
            }
        }
        if (!drop) {
            text.append(ln);
            text.push_back('\n');
        }
        if (in_hijack && (t.starts_with("[hijack]") || t.starts_with(key))) {
            insert_at = text.size();
        }
        if (end == std::string_view::npos) {
            break;
        }
        rest.remove_prefix(end + 1);
    }
    if (add) {
        if (found) {
            err = std::string(key) + " " + std::string(val) + " exists";
            return false;
        }
        if (insert_at == std::string::npos) {
            err = "no [hijack] section";
            return false;
        }
        text.insert(insert_at, std::string(key) + " = " + std::string(val) + "\n");
    } else if (!found) {
        err = "no " + std::string(key) + " " + std::string(val);
        return false;
    }
    if (!write_text(conf_path, text)) {
        err = "cannot write " + conf_path;
        return false;
    }
    if (!reload(err)) {
        std::string ignored;
        write_text(conf_path, old);
        reload(ignored);
        return false;
    }
    return true;
}

void
Daemon::config_text(std::string& out) {
    const std::string* paths[] = {&conf_path, &cfg.statement_match_path};
    char buf[4096];

    for (const std::string* p : paths) {
        out += "# " + *p + "\n";
        FILE* f = fopen(p->c_str(), "r");
        if (!f) {
            out += "error: cannot open\n";
            continue;
        }
        size_t n;
        while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
            out.append(buf, n);
        }
        fclose(f);
        if (!out.empty() && out.back() != '\n') {
            out += "\n";
        }
    }
}

void
Daemon::admin_cmd(std::string_view cmd, std::string_view arg, std::string& out) {
    if (cmd == "status") {
        dstatus.status(*this, out);
    } else if (cmd == "config") {
        config_text(out);
    } else if (cmd == "reload") {
        std::string err;
        if (reload(err)) {
            out = "ok\n";
        } else {
            out = "error: " + err + "\n";
        }
    } else if (cmd == "monitor") {
        if (arg == "on" || arg == "off") {
            monitor_on = arg == "on";
            std::string err;
            reload(err);
            out = "ok\n";
        } else {
            out = "error: monitor on|off\n";
        }
    } else if (cmd == "attach") {
        unsigned count = 0;
        Monitor* m = monitor.get();
        if (!m) {
            out = "error: monitor is off; attach needs a pid\n";
            return;
        }
        DIR* d = opendir("/proc");
        dirent* e = nullptr;
        while (d && (e = readdir(d))) {
            char* endp = nullptr;
            long pid = strtol(e->d_name, &endp, 10);
            if (*endp || pid <= 0 || pid == getpid() || !m->wanted(static_cast<pid_t>(pid))) {
                continue;
            }
            if (attach_to_client(static_cast<int>(pid), -1)) {
                count++;
            }
        }
        if (d) {
            closedir(d);
        }
        out = "attaching " + std::to_string(count) + " process(es)\n";
    } else if (cmd == "detach" || cmd == "enable") {
        bool on = cmd == "enable";
        int pid = 0;
        unsigned count = 0;
        if (!arg.empty()) {
            pid = atoi(std::string(arg).c_str());
        }
        bool seen = false;
        for (auto& kv : agents) {
            if (pid == 0 || kv.second.pid == pid) {
                seen = true;
                if (set_enabled(kv.second, on)) {
                    count++;
                }
            }
        }
        if (pid > 0 && !seen) {
            /* ERTL-loaded, but its agent has not connected to this daemon yet */
            int regfd = bpf_map__fd(skel->maps.bncl_proc_agentreg_map);
            uint32_t key = static_cast<uint32_t>(pid);
            uint64_t reg = 0;
            AgentConn tmp;
            tmp.pid = pid;
            if (bpf_map_lookup_elem(regfd, &key, &reg) == 0 && set_enabled(tmp, on)) {
                count++;
            }
        }
        if (on) {
            out = "enabled ";
        } else {
            out = "detached ";
        }
        out += std::to_string(count) + " agent(s)\n";
    } else if (cmd == "procs") {
        dstatus.procs(*this, out);
    } else if (cmd == "cli" || cmd == "port") {
        /* cli add|rm <mode,"exe" "args"...>, port add|rm <port> */
        std::string_view verb = arg.substr(0, arg.find(' '));
        std::string_view val;
        std::string err;
        const char* key = "intercept_cli";
        if (cmd == "port") {
            key = "intercept_port";
        }
        if (verb.size() < arg.size()) {
            val = arg.substr(verb.size() + 1);
        }
        if (verb != "add" && verb != "rm") {
            out = "error: " + std::string(cmd) + " add|rm <value>\n";
        } else if (conf_edit(key, verb == "add", val, err)) {
            out = "ok\n";
        } else {
            out = "error: " + err + "\n";
        }
    } else if (cmd == "stmt") {
        std::string_view verb = arg.substr(0, arg.find(' '));
        std::string_view rest;
        std::string_view name;
        std::string_view query;
        std::string err;
        if (verb.size() < arg.size()) {
            rest = arg.substr(verb.size() + 1);
        }
        name = rest.substr(0, rest.find(' '));
        if (name.size() < rest.size()) {
            query = rest.substr(name.size() + 1);
        }
        if (verb != "add" && verb != "rm") {
            out = "error: stmt add <name> <query> | stmt rm <name>\n";
        } else if (stmt_edit(verb == "add", name, query, err)) {
            out = "ok\n";
        } else {
            out = "error: " + err + "\n";
        }
    } else {
        out = "error: unknown command\n";
    }
}

void
Daemon::on_admin(int conn) {
    std::string req;
    char buf[4096];

    /* one line, up to 64 KiB: a statement's query rides on it */
    while (req.find('\n') == std::string::npos && req.size() < 65536) {
        pollfd pfd = {conn, POLLIN, 0};
        if (poll(&pfd, 1, 1000) <= 0) {
            break;
        }
        ssize_t n = recv(conn, buf, sizeof(buf), 0);
        if (n <= 0) {
            break;
        }
        req.append(buf, static_cast<size_t>(n));
    }
    if (req.empty()) {
        close(conn);
        return;
    }
    size_t nl = req.find_first_of("\r\n");
    if (nl != std::string::npos) {
        req.resize(nl);
    }
    std::string_view cmd(req);
    std::string_view arg;
    size_t sp = cmd.find(' ');
    if (sp != std::string_view::npos) {
        arg = cmd.substr(sp + 1);
        cmd = cmd.substr(0, sp);
    }
    std::string out;

    if (cmd == "attach" && !arg.empty()) {
        /* the event loop replies once the attach finishes */
        int pid = atoi(std::string(arg).c_str());
        if (!on_loop([&] { attach_to_client(pid, conn); })) {
            reply_admin(conn, "error: daemon is stopping\n");
        }
        return;
    }
    if (cmd == "down") {
        reply_admin(conn, "ok\n");
        on_loop([this] { stop(); });
        return;
    }
    if (!on_loop([&] { admin_cmd(cmd, arg, out); })) {
        out = "error: daemon is stopping\n";
    }
    reply_admin(conn, out);
}

/* --- HTTP admin ------------------------------------------------------------ */

namespace {

void
ev_http(evhttp_request* req, void* arg) {
    static_cast<Daemon*>(arg)->on_http(req);
}

void
ev_stop(evutil_socket_t, short, void* arg) {
    Daemon* d = static_cast<Daemon*>(arg);
    d->on_loop([d] { d->stop(); });
}

void
reply_http(evhttp_request* req, std::string_view s) {
    int code = HTTP_OK;
    evbuffer* b = evbuffer_new();
    if (s.starts_with("error")) {
        code = HTTP_BADREQUEST;
    }
    evbuffer_add(b, s.data(), s.size());
    evhttp_add_header(evhttp_request_get_output_headers(req), "Content-Type",
                      "text/plain; charset=utf-8");
    evhttp_send_reply(req, code, nullptr, b);
    evbuffer_free(b);
}

} // namespace

bool
Daemon::open_http() {
    if (cfg.admin_http.empty()) {
        return true;
    }
    size_t colon = cfg.admin_http.rfind(':');
    std::string addr = cfg.admin_http.substr(0, colon);
    unsigned port = static_cast<unsigned>(atoi(cfg.admin_http.c_str() + colon + 1));

    http = evhttp_new(admin_base);
    if (!http || evhttp_bind_socket(http, addr.c_str(), static_cast<uint16_t>(port)) != 0) {
        fprintf(stderr, "daemon: admin_http %s: cannot listen\n", cfg.admin_http.c_str());
        return false;
    }
    evhttp_set_allowed_methods(http, EVHTTP_REQ_GET | EVHTTP_REQ_POST);
    evhttp_set_gencb(http, ev_http, this);
    fprintf(stderr, "daemon: admin http on %s\n", cfg.admin_http.c_str());
    return true;
}

void
Daemon::on_http(evhttp_request* req) {
    std::string_view path = evhttp_request_get_uri(req);
    std::string_view cmd;
    std::string_view arg;
    std::string out;

    if (size_t q = path.find('?'); q != std::string_view::npos) {
        path = path.substr(0, q);
    }
    while (path.starts_with("/")) {
        path.remove_prefix(1);
    }
    cmd = path;
    if (size_t sl = path.find('/'); sl != std::string_view::npos) {
        cmd = path.substr(0, sl);
        arg = path.substr(sl + 1);
    }

    if (evhttp_request_get_command(req) != EVHTTP_REQ_POST && cmd != "status" && cmd != "config" &&
        cmd != "procs") {
        reply_http(req, "error: use POST\n");
        return;
    }
    if (cmd == "attach" && !arg.empty()) {
        int pid = atoi(std::string(arg).c_str());
        bool ok = false;
        on_loop([&] { ok = attach_to_client(pid, -1); });
        if (ok) {
            out = "attaching " + std::to_string(pid) + "\n";
        } else {
            out = "error: cannot attach to " + std::to_string(pid) + "\n";
        }
        reply_http(req, out);
        return;
    }
    if (cmd == "stmt") {
        /* POST /stmt/add or /stmt/rm, form body: name=...&query=... */
        evbuffer* in = evhttp_request_get_input_buffer(req);
        std::string body(evbuffer_get_length(in), '\0');
        evbuffer_copyout(in, body.data(), body.size());
        evkeyvalq form;
        TAILQ_INIT(&form);
        evhttp_parse_query_str(body.c_str(), &form);
        const char* name = evhttp_find_header(&form, "name");
        const char* query = evhttp_find_header(&form, "query");
        std::string err;
        if (!query) {
            query = "";
        }
        if (arg != "add" && arg != "rm") {
            out = "error: POST /stmt/add or /stmt/rm\n";
        } else if (!name) {
            out = "error: name is required\n";
        } else {
            bool ok = false;
            if (!on_loop([&] { ok = stmt_edit(arg == "add", name, query, err); })) {
                err = "daemon is stopping";
            }
            if (ok) {
                out = "ok\n";
            } else {
                out = "error: " + err + "\n";
            }
        }
        evhttp_clear_headers(&form);
        reply_http(req, out);
        return;
    }
    if (cmd == "cli" || cmd == "port") {
        /* POST /cli/add, /cli/rm, /port/add or /port/rm, form body: value=... */
        evbuffer* in = evhttp_request_get_input_buffer(req);
        std::string body(evbuffer_get_length(in), '\0');
        evbuffer_copyout(in, body.data(), body.size());
        evkeyvalq form;
        TAILQ_INIT(&form);
        evhttp_parse_query_str(body.c_str(), &form);
        const char* val = evhttp_find_header(&form, "value");
        std::string line = std::string(arg) + " ";
        if (val) {
            line += val;
        }
        evhttp_clear_headers(&form);
        if (!on_loop([&] { admin_cmd(cmd, line, out); })) {
            out = "error: daemon is stopping\n";
        }
        reply_http(req, out);
        return;
    }
    if (cmd == "down") {
        /* stop on the next loop pass, once the reply is written */
        timeval tv = {0, 200000};
        reply_http(req, "ok\n");
        event_base_once(admin_base, -1, EV_TIMEOUT, ev_stop, this, &tv);
        return;
    }
    if (!on_loop([&] { admin_cmd(cmd, arg, out); })) {
        out = "error: daemon is stopping\n";
    }
    reply_http(req, out);
}

} // namespace bncl::daemon
