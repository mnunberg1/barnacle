/* SPDX-License-Identifier: GPL-2.0 */
#pragma once

/**
 * @file mysql.h
 * MySQL protocol state for one connection. Parsing only, no I/O. Callers keep
 * the request/response bytes; the parser keeps only position and state.
 */

#include "mysql/query.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace bncl::mysql {

/** Largest payload of one packet. */
constexpr uint32_t MAX_PAYLOAD = 0xFFFFFF;

/** A send after a recv (or vice versa) starts a new message. */
enum class LastIOOp { UNKNOWN, SEND, RECV };

enum class ParseStatus {
    /** Complete; for a request `query` is set (empty if not COM_QUERY). */
    OK,
    /** Re-feed with more bytes appended; the first byte must not change. */
    NEED_MORE,
    PARSE_ERR,
    /** Server error response; relay it, do not cache. Responses only. */
    SQL_ERR,
    /** SSLRequest; relay it, then the stream is TLS. Requests only. */
    TLS_UPGRADE,
};

class Conn {
public:
    /**
     * @param buf the buffered request, from its first byte
     * @param query out: statement text inside `buf`
     */
    ParseStatus
    feed_request(std::string_view buf, std::string_view& query);

    /**
     * [AISLOP]:
     * @param buf the buffered response, from its first byte; grows between
     * calls until the response completes
     * @param result out: the whole response inside `buf`
     * @param sql_error out: server error code on SQL_ERR
     */
    ParseStatus
    feed_response_caching(std::string_view buf, std::string_view& result, int& sql_error);

    /** Tracks state through a response without retaining it. Streaming. */
    ParseStatus
    feed_response(std::string_view buf);

    /** Direction of the last I/O on the connection. */
    LastIOOp last_op = LastIOOp::UNKNOWN;

    /** Sequence id of the last request; the response continues from it. */
    uint8_t
    seq() const {
        return last_seq;
    }

    /** Whether an OK/EOF has reported the transaction state yet. */
    bool
    txn_known() const {
        return txn_seen;
    }

    /** Last OK/EOF reported SERVER_STATUS_IN_TRANS. */
    bool
    in_txn() const {
        return txn;
    }

    /** CLIENT_DEPRECATE_EOF framing: -1 not yet seen, else 0/1. */
    int
    deprecate_eof() const {
        return deof;
    }

    /** The last completed response was a single plain result set. */
    bool
    cacheable() const {
        return plain_rs;
    }

    void
    reset();

private:
    /** Position within a response. */
    enum class RState : uint8_t { IDLE, COLS, COL_EOF, ROWS, DONE };

    ParseStatus
    stream(const uint8_t* p, size_t n, size_t& used);
    ParseStatus
    packet();

    /** Payload length of the current packet. */
    uint32_t pkt_len = 0;
    /** Payload bytes of the current packet not yet consumed. */
    uint32_t pkt_left = 0;
    /** Header of the current packet: 3-byte length, then sequence id. */
    uint8_t hdr[4] = {};
    /** Bytes of `hdr` received so far. */
    uint8_t hdr_len = 0;
    /** Bytes of `head` filled so far. */
    uint8_t head_len = 0;
    RState rs = RState::IDLE;

    /** Current packet is a continuation of a MAX_PAYLOAD packet. */
    bool cont = false;
    /** In the connection phase; responses are tracked only for status. */
    bool handshake = false;

    /** Current response has had SERVER_MORE_RESULTS_EXISTS. */
    uint8_t multi : 1 = 0;
    /** Backs cacheable(). */
    uint8_t plain_rs : 1 = 0;
    /** Backs in_txn(). */
    uint8_t txn : 1 = 0;
    /** Backs txn_known(). */
    uint8_t txn_seen : 1 = 0;
    /** `caps` holds the client's capability flags. */
    uint8_t caps_known : 1 = 0;

    /** Leading bytes of the current packet's payload. */
    uint8_t head[32] = {};
    /** Column definitions left in the current result set. */
    uint64_t cols_left = 0;
    /** Bytes of the response buffer already parsed by feed_response_caching(). */
    size_t fed = 0;
    /** Client capability flags from the handshake response. */
    uint32_t caps = 0;
    /** Server error code of the last ERR packet. */
    uint16_t err_code = 0;
    /** Backs seq(). */
    uint8_t last_seq = 0;
    /** Backs deprecate_eof(). */
    int8_t deof = -1;
};

/** Column definition (Protocol::ColumnDefinition41). */
struct Column {
    std::string catalog;
    std::string schema;
    /** Table alias. */
    std::string table;
    /** Table name. */
    std::string org_table;
    /** Column alias. */
    std::string name;
    /** Column name. */
    std::string org_name;
    /** Display length. */
    uint32_t length = 0;
    uint16_t charset = 0;
    uint16_t flags = 0;
    /** Column type (MYSQL_TYPE_*). */
    uint8_t type = 0;
    uint8_t decimals = 0;
};

/** Empty optional is SQL NULL. */
using Value = std::optional<std::string>;

/** A text-protocol result set, independent of the connection it came from. */
struct ResultSet {
    std::vector<Column> cols;
    std::vector<std::vector<Value>> rows;
    /** Server status flags of the terminating OK/EOF. */
    uint16_t status = 0;
    /** Warning count of the terminating OK/EOF. */
    uint16_t warnings = 0;
};

/**
 * @param resp a complete COM_QUERY response
 * @param deprecate_eof the framing it was produced with
 * @return false if it is not a single plain result set
 */
bool
parse_resultset(std::string_view resp, bool deprecate_eof, ResultSet& out);

/**
 * Append the wire form of `rs` for a connection.
 * @param deprecate_eof the target connection's framing
 * @param seq sequence id of the first packet
 */
void
encode_resultset(const ResultSet& rs, bool deprecate_eof, uint8_t seq, std::vector<uint8_t>& out);

/**
 * Project a user's query out of a canonical result set.
 * @param in the canonical result
 * @param qc the user's rows, and columns if any
 * @param base the row of the full result that `in` starts at
 * @return false if a requested column is not in `in`
 */
bool
customize_resultset(const ResultSet& in, const QueryCustomization& qc, uint64_t base,
                    ResultSet& out);

/**
 * @param buf client bytes, from the first byte of a request
 * @return bytes of the first complete request in `buf`, or 0 if it is incomplete
 */
size_t
request_size(std::string_view buf);

/**
 * Append a COM_QUERY request.
 * @return false if `sql` does not fit one packet
 */
bool
encode_query(std::string_view sql, std::vector<uint8_t>& out);

/**
 * Append an ERR packet.
 * @param seq its sequence id
 */
void
encode_error(uint16_t code, std::string_view msg, uint8_t seq, std::vector<uint8_t>& out);

/**
 * Cache format: JSON, readable by any Valkey client.
 * `{"columns":[{...}],"rows":[["v",null,...]],"status":N,"warnings":N}`;
 * a value that is not valid UTF-8 is `{"b64":"..."}`.
 */
void
resultset_to_json(const ResultSet& rs, std::string& out);

/** @return false if `json` is not in the format resultset_to_json writes */
bool
resultset_from_json(std::string_view json, ResultSet& out);

} // namespace bncl::mysql
